use browrust_core::{BrowError, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::{debug, warn};

/// Incoming asynchronous CDP event notification.
#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub session_id: Option<String>,
    pub params: Value,
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

/// Lightweight multiplexed CDP JSON-RPC transport over `tokio-tungstenite`.
/// Supports concurrent commands, flattened target `sessionId` routing, and event subscriptions.
pub struct CdpTransport {
    tx: mpsc::UnboundedSender<String>,
    pending: PendingMap,
    next_id: AtomicU64,
    events_tx: broadcast::Sender<CdpEvent>,
    _writer_task: tokio::task::JoinHandle<()>,
    _reader_task: tokio::task::JoinHandle<()>,
}

impl CdpTransport {
    pub async fn connect(ws_url: &str) -> Result<Arc<Self>> {
        let (ws_stream, _) = connect_async(ws_url)
            .await
            .map_err(|e| BrowError::Cdp(format!("WebSocket connect failed ({ws_url}): {e}")))?;

        let (mut write, mut read) = ws_stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel::<CdpEvent>(512);

        let writer_task = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let Err(e) = write.send(Message::Text(msg.into())).await {
                    debug!("CDP writer closed: {e}");
                    break;
                }
            }
        });

        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let reader_task = tokio::spawn(async move {
            while let Some(item) = read.next().await {
                let text = match item {
                    Ok(Message::Text(t)) => t,
                    Ok(Message::Close(_)) => break,
                    Ok(_) => continue,
                    Err(e) => {
                        debug!("CDP reader error: {e}");
                        break;
                    }
                };

                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    warn!("ignoring malformed CDP frame");
                    continue;
                };

                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    let waiter = pending_reader.lock().await.remove(&id);
                    if let Some(sender) = waiter {
                        if let Some(err) = val.get("error") {
                            let _ = sender.send(Err(BrowError::Cdp(err.to_string())));
                        } else {
                            let res = val.get("result").cloned().unwrap_or(Value::Null);
                            let _ = sender.send(Ok(res));
                        }
                    }
                } else if let Some(method) = val.get("method").and_then(Value::as_str) {
                    let event = CdpEvent {
                        method: method.to_string(),
                        session_id: val
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        params: val.get("params").cloned().unwrap_or(Value::Null),
                    };
                    let _ = events_tx_send(&events_reader, event);
                }
            }

            // Fail all pending callers if socket terminates unexpectedly.
            let mut map = pending_reader.lock().await;
            for (_, sender) in map.drain() {
                let _ = sender.send(Err(BrowError::Cdp("CDP connection closed".to_string())));
            }
        });

        Ok(Arc::new(Self {
            tx,
            pending,
            next_id: AtomicU64::new(1),
            events_tx,
            _writer_task: writer_task,
            _reader_task: reader_task,
        }))
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    /// Sends a browser-level CDP command (no `sessionId`).
    pub async fn send(&self, method: &str, params: Value) -> Result<Value> {
        self.send_with_timeout(method, params, None, Duration::from_secs(20))
            .await
    }

    /// Sends a target-scoped CDP command with flattened `sessionId`.
    pub async fn send_session(
        &self,
        session_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.send_with_timeout(method, params, Some(session_id), Duration::from_secs(20))
            .await
    }

    pub async fn send_with_timeout(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("sessionId".to_string(), Value::String(sid.to_string()));
            }
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending.lock().await.insert(id, resp_tx);

        let serialized = payload.to_string();
        if self.tx.send(serialized).is_err() {
            self.pending.lock().await.remove(&id);
            return Err(BrowError::Cdp("CDP transport channel closed".to_string()));
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(BrowError::Cdp(format!(
                "response channel dropped for '{method}'"
            ))),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(BrowError::Timeout(format!(
                    "CDP command '{method}' timed out after {}s",
                    timeout.as_secs()
                )))
            }
        }
    }
}

fn events_tx_send(tx: &broadcast::Sender<CdpEvent>, event: CdpEvent) -> usize {
    tx.send(event).unwrap_or(0)
}
