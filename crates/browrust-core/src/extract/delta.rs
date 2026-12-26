use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// Canonical snapshot stored per `(session_id, url)` to enable incremental delta diffs.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub url: String,
    pub canonical_text: String,
}

/// Output of comparing a new page snapshot against the previous one in the same session.
#[derive(Debug, Clone)]
pub struct DeltaResult {
    pub text: String,
    pub is_delta: bool,
    pub saved_pct: Option<f32>,
}

/// Computes compact structural delta diffs (`+` added / `-` removed lines) for repeat reads
/// of the same page, drastically cutting uncached prompt tokens and maximizing KV-cache stability.
#[derive(Debug, Default)]
pub struct DeltaEngine {
    snapshots: Mutex<HashMap<String, Snapshot>>,
}

impl DeltaEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Compares `current_text` against the previous snapshot for `session_id` at `url`.
    /// Updates the stored snapshot and returns either a compact delta or the full snapshot.
    #[must_use]
    pub fn compute_and_update(
        &self,
        session_id: &str,
        url: &str,
        current_text: &str,
        allow_delta: bool,
    ) -> DeltaResult {
        let prev = self.snapshots.lock().ok().and_then(|mut map| {
            let previous = map.get(session_id).cloned();
            map.insert(
                session_id.to_string(),
                Snapshot {
                    url: url.to_string(),
                    canonical_text: current_text.to_string(),
                },
            );
            previous
        });

        if !allow_delta {
            return DeltaResult {
                text: current_text.to_string(),
                is_delta: false,
                saved_pct: None,
            };
        }

        let Some(prev) = prev else {
            return DeltaResult {
                text: current_text.to_string(),
                is_delta: false,
                saved_pct: None,
            };
        };

        if prev.url != url {
            return DeltaResult {
                text: current_text.to_string(),
                is_delta: false,
                saved_pct: None,
            };
        }

        if prev.canonical_text == current_text {
            let marker = "[DELTA: unchanged since last snapshot]".to_string();
            let saved = pct_saved(current_text.len(), marker.len());
            return DeltaResult {
                text: marker,
                is_delta: true,
                saved_pct: Some(saved),
            };
        }

        let diff = compute_line_delta(&prev.canonical_text, current_text);
        let full_len = current_text.len();
        // Only emit delta when it genuinely saves at least 30% of output size.
        if full_len > 0 && diff.len() * 10 < full_len * 7 {
            let saved = pct_saved(full_len, diff.len());
            DeltaResult {
                text: diff,
                is_delta: true,
                saved_pct: Some(saved),
            }
        } else {
            DeltaResult {
                text: current_text.to_string(),
                is_delta: false,
                saved_pct: None,
            }
        }
    }

    pub fn clear_session(&self, session_id: &str) {
        if let Ok(mut map) = self.snapshots.lock() {
            map.remove(session_id);
        }
    }
}

fn compute_line_delta(old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let old_set: HashSet<&str> = old_lines.iter().copied().collect();
    let new_set: HashSet<&str> = new_lines.iter().copied().collect();

    let mut out = vec!["[DELTA]".to_string()];
    let mut removed = 0usize;
    let mut added = 0usize;

    for line in &old_lines {
        if !new_set.contains(line) {
            out.push(format!("- {line}"));
            removed += 1;
        }
    }
    for line in &new_lines {
        if !old_set.contains(line) {
            out.push(format!("+ {line}"));
            added += 1;
        }
    }
    out.insert(1, format!("summary: +{added} -{removed} line(s)"));
    out.join("\n")
}

fn pct_saved(full_bytes: usize, emitted_bytes: usize) -> f32 {
    if full_bytes == 0 || emitted_bytes >= full_bytes {
        return 0.0;
    }
    ((full_bytes - emitted_bytes) as f32 / full_bytes as f32) * 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_unchanged_and_compact_deltas() {
        let engine = DeltaEngine::new();
        let full = (0..30)
            .map(|i| format!("Line {i}: steady product description content"))
            .collect::<Vec<_>>()
            .join("\n");

        let r1 = engine.compute_and_update("s1", "https://example.com/", &full, true);
        assert!(!r1.is_delta);

        let r2 = engine.compute_and_update("s1", "https://example.com/", &full, true);
        assert!(r2.is_delta);
        assert!(r2.text.contains("unchanged"));
        assert!(r2.saved_pct.unwrap_or(0.0) > 90.0);

        let updated = full.replace("Line 5: steady", "Line 5: UPDATED");
        let r3 = engine.compute_and_update("s1", "https://example.com/", &updated, true);
        assert!(r3.is_delta);
        assert!(r3.text.contains("- Line 5: steady"));
        assert!(r3.text.contains("+ Line 5: UPDATED"));
        assert!(r3.saved_pct.unwrap_or(0.0) > 75.0);
    }

    #[test]
    fn resets_on_url_change() {
        let engine = DeltaEngine::new();
        let _ = engine.compute_and_update("s1", "https://a.test", "alpha", true);
        let r2 = engine.compute_and_update("s1", "https://b.test", "beta", true);
        assert!(!r2.is_delta);
        assert_eq!(r2.text, "beta");
    }
}
