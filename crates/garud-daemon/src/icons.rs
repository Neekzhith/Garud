//! Background icon extractor and cache keyed by lowercase executable path.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};

use core_ipc::{AppIcon, AppIconBatch, AppIconRequest};

use crate::winapi::icons::extract_process_icon;

const MAX_CACHED_ICONS: usize = 512;
const MAX_BATCH_ITEMS: usize = 64;

struct IconState {
    cache: HashMap<String, Option<AppIcon>>,
    pending: HashSet<String>,
}

/// Non-blocking icon cache backed by a single worker thread.
pub struct IconCache {
    state: Arc<Mutex<IconState>>,
    tx: Sender<AppIconRequest>,
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IconCache {
    pub fn new() -> Self {
        let state = Arc::new(Mutex::new(IconState {
            cache: HashMap::new(),
            pending: HashSet::new(),
        }));
        let (tx, rx) = mpsc::channel::<AppIconRequest>();

        let state_bg = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("icon-loader".into())
            .spawn(move || {
                while let Ok(request) = rx.recv() {
                    let key = request.path.to_ascii_lowercase();
                    let icon =
                        extract_process_icon(request.pid, &request.path).map(|(width, height, rgba)| {
                            AppIcon {
                                path: request.path.clone(),
                                width,
                                height,
                                rgba,
                            }
                        });
                    if let Ok(mut guard) = state_bg.lock() {
                        if guard.cache.len() >= MAX_CACHED_ICONS {
                            guard.cache.clear();
                        }
                        guard.cache.insert(key.clone(), icon);
                        guard.pending.remove(&key);
                    }
                }
            });

        Self { state, tx }
    }

    /// Returns resolved icons and finished misses for `items`, and queues
    /// uncached paths onto the background extractor without blocking.
    pub fn fetch_or_queue(&self, items: &[AppIconRequest]) -> AppIconBatch {
        let mut batch = AppIconBatch::default();
        let mut to_queue = Vec::new();

        if let Ok(mut guard) = self.state.lock() {
            for item in items.iter().take(MAX_BATCH_ITEMS) {
                if item.path.is_empty() {
                    continue;
                }
                let key = item.path.to_ascii_lowercase();
                match guard.cache.get(&key) {
                    Some(Some(icon)) => batch.icons.push(icon.clone()),
                    Some(None) => batch.unavailable.push(item.path.clone()),
                    None => {
                        if guard.pending.insert(key) {
                            to_queue.push(item.clone());
                        }
                    }
                }
            }
        }

        let mut failed = Vec::new();
        for request in to_queue {
            if self.tx.send(request.clone()).is_err() {
                failed.push(request.path.to_ascii_lowercase());
            }
        }
        if !failed.is_empty() {
            if let Ok(mut guard) = self.state.lock() {
                for key in failed {
                    guard.pending.remove(&key);
                }
            }
        }

        batch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    #[test]
    fn first_fetch_queues_then_resolves_icon_for_windows_explorer() {
        let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        else {
            return;
        };
        let explorer = PathBuf::from(root).join("explorer.exe");
        if !explorer.exists() {
            return;
        }
        let path = explorer.to_string_lossy().into_owned();
        let cache = IconCache::new();
        let request = [AppIconRequest {
            pid: 0,
            path: path.clone(),
        }];

        let first = cache.fetch_or_queue(&request);
        assert!(first.icons.is_empty());
        assert!(first.unavailable.is_empty());

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let batch = cache.fetch_or_queue(&request);
            if let Some(icon) = batch.icons.first() {
                assert_eq!((icon.width, icon.height), (24, 24));
                assert_eq!(icon.rgba.len(), 24 * 24 * 4);
                assert!(icon.rgba.chunks_exact(4).any(|px| px[3] > 0));
                return;
            }
            if !batch.unavailable.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "icon cache never settled for {path}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
