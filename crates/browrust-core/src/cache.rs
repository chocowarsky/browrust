use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Cached HTTP response body with conditional validation headers.
#[derive(Debug, Clone)]
pub struct CachedPage {
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub body: String,
    pub raw_bytes: usize,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_at: Instant,
}

impl CachedPage {
    #[must_use]
    pub fn is_fresh(&self, ttl: Duration) -> bool {
        self.fetched_at.elapsed() < ttl
    }
}

/// Thread-safe bounded LRU cache for Tier 0/1 HTTP pages.
pub struct PageCache {
    inner: Mutex<LruCache<String, CachedPage>>,
    ttl: Duration,
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
}

impl PageCache {
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            inner: Mutex::new(LruCache::new(cap)),
            ttl,
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn get(&self, url: &str) -> Option<CachedPage> {
        let mut guard = self.inner.lock().ok()?;
        let entry = guard.get(url).cloned();
        if entry.is_some() {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            self.misses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        entry
    }

    #[must_use]
    pub fn get_fresh(&self, url: &str) -> Option<CachedPage> {
        let page = self.get(url)?;
        if page.is_fresh(self.ttl) {
            Some(page)
        } else {
            None
        }
    }

    pub fn insert(&self, url: String, page: CachedPage) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.put(url, page);
        }
    }

    pub fn refresh_timestamp(&self, url: &str) -> Option<CachedPage> {
        let mut guard = self.inner.lock().ok()?;
        if let Some(entry) = guard.get_mut(url) {
            entry.fetched_at = Instant::now();
            return Some(entry.clone());
        }
        None
    }

    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    #[must_use]
    pub fn hits(&self) -> u64 {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[must_use]
    pub fn misses(&self) -> u64 {
        self.misses.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_page(url: &str, body: &str) -> CachedPage {
        CachedPage {
            final_url: url.to_string(),
            status: 200,
            content_type: "text/html".to_string(),
            body: body.to_string(),
            raw_bytes: body.len(),
            etag: Some("\"abc\"".to_string()),
            last_modified: None,
            fetched_at: Instant::now(),
        }
    }

    #[test]
    fn cache_evicts_lru_and_tracks_hits() {
        let cache = PageCache::new(2, Duration::from_secs(60));
        cache.insert("https://a.test".into(), sample_page("https://a.test", "A"));
        cache.insert("https://b.test".into(), sample_page("https://b.test", "B"));
        assert!(cache.get_fresh("https://a.test").is_some());
        cache.insert("https://c.test".into(), sample_page("https://c.test", "C"));
        assert!(cache.get("https://b.test").is_none());
        assert!(cache.get("https://a.test").is_some());
        assert!(cache.get("https://c.test").is_some());
        assert_eq!(cache.hits(), 3);
        assert_eq!(cache.misses(), 1);
    }

    #[test]
    fn cache_respects_ttl() {
        let cache = PageCache::new(4, Duration::from_millis(1));
        cache.insert("https://x.test".into(), sample_page("https://x.test", "X"));
        std::thread::sleep(Duration::from_millis(10));
        assert!(cache.get_fresh("https://x.test").is_none());
        assert!(cache.get("https://x.test").is_some());
    }
}
