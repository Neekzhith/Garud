//! Authenticode cache keyed by file path and modification stamp.
//!
//! A 1 Hz scan asks about the same files again and again. The cache keeps the
//! result until the file's size or modification time changes.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use crate::winapi::authenticode::{verify_file, SignatureInfo};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: String,
    modified_ms: u128,
    size: u64,
}

/// Thread-safe signature cache.
pub struct SignatureCache {
    entries: Mutex<HashMap<CacheKey, SignatureInfo>>,
}

impl SignatureCache {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the signature of `path`, using a cached result when it is fresh.
    pub fn verify(&self, path: &str) -> SignatureInfo {
        let key = std::fs::metadata(path).ok().map(|meta| CacheKey {
            path: path.to_string(),
            modified_ms: meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|duration| duration.as_millis())
                .unwrap_or(0),
            size: meta.len(),
        });

        if let Some(key) = &key {
            if let Ok(entries) = self.entries.lock() {
                if let Some(info) = entries.get(key) {
                    return info.clone();
                }
            }
        }

        let info = verify_file(path);
        if let (Some(key), Ok(mut entries)) = (key, self.entries.lock()) {
            entries.insert(key, info.clone());
        }
        info
    }
}
