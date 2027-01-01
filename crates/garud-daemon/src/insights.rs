//! Module F: offline app insights handler (PE version info, filesystem metadata,
//! first-seen timestamp from `process_history`, cached on-demand SHA-256, and
//! embedded knowledge base).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ipc::{AppInsight, ErrorCode, IpcError, Response};

use crate::service::Shared;
use crate::winapi::pe::{file_name_for_insight, read_version_info};

/// Skip hashing files larger than 256 MiB so on-demand inspection stays snappy.
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum cached SHA-256 entries kept in memory.
const MAX_HASH_CACHE_ENTRIES: usize = 512;

type CacheKey = (String, u64, i64);

/// Bounded in-memory cache of SHA-256 hex digests keyed by
/// `(lowercased path, file size, modified_ms)`.
#[derive(Default)]
pub struct Sha256Cache {
    entries: Mutex<HashMap<CacheKey, Option<String>>>,
}

impl Sha256Cache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn hash_file_cached(&self, path: &str, size: u64, modified_ms: i64) -> Option<String> {
        let key = (path.to_ascii_lowercase(), size, modified_ms);
        if let Ok(guard) = self.entries.lock() {
            if let Some(hit) = guard.get(&key) {
                return hit.clone();
            }
        }
        let digest = if size <= MAX_HASH_BYTES {
            sha256_file_hex(path).ok()
        } else {
            None
        };
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= MAX_HASH_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(key, digest.clone());
        }
        digest
    }
}

/// Answers `GetAppInsights` for one path on disk.
pub fn get_insights(shared: &Shared, path: &str) -> Response {
    match build_insight(shared, path) {
        Ok(insight) => Response::AppInsights(Box::new(insight)),
        Err(err) => Response::Error(err),
    }
}

fn system_time_to_unix_ms(time: SystemTime) -> Option<i64> {
    let dur = time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(dur.as_millis()).ok()
}

fn file_timestamps_and_size(path: &str) -> (Option<i64>, Option<i64>, Option<u64>) {
    let Ok(meta) = fs::metadata(path) else {
        return (None, None, None);
    };
    let created_ms = meta.created().ok().and_then(system_time_to_unix_ms);
    let modified_ms = meta.modified().ok().and_then(system_time_to_unix_ms);
    let size = meta.is_file().then_some(meta.len());
    (created_ms, modified_ms, size)
}

fn build_insight(shared: &Shared, path: &str) -> Result<AppInsight, IpcError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "path must not be empty",
        ));
    }
    if !Path::new(trimmed).exists() {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            format!("file `{trimmed}` does not exist"),
        ));
    }
    let file_version = read_version_info(trimmed);
    let knowledge = shared
        .knowledge
        .as_ref()
        .and_then(|kb| kb.lookup(file_name_for_insight(trimmed)));
    let (created_ms, modified_ms, size) = file_timestamps_and_size(trimmed);
    let first_seen_ms = shared
        .store
        .lock()
        .ok()
        .and_then(|store| store.first_seen_ms_for_path(trimmed).ok().flatten());
    let sha256 = match (size, modified_ms) {
        (Some(sz), Some(mtime)) => shared.sha256_cache.hash_file_cached(trimmed, sz, mtime),
        _ => None,
    };

    Ok(AppInsight {
        path: trimmed.to_string(),
        file_version,
        knowledge,
        created_ms,
        modified_ms,
        first_seen_ms,
        sha256,
    })
}

/// Computes lowercase hex SHA-256 of a file using pure Rust (zero extra crates).
fn sha256_file_hex(path: &str) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish_hex())
}

/// Minimal FIPS 180-4 SHA-256 implementation (zero dependencies, zero unsafe).
struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
    }

    fn finish_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(out, "{word:08x}");
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_bytes(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finish_hex()
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_cache_hits_and_invalidates_on_metadata_change() {
        let dir = std::env::temp_dir().join(format!("garud_sha_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("sample.bin");
        fs::write(&file, b"abc").expect("write temp file");
        let path_str = file.to_string_lossy().to_string();

        let cache = Sha256Cache::new();
        let h1 = cache.hash_file_cached(&path_str, 3, 1000).expect("hash 1");
        assert_eq!(
            h1,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // Overwrite content while querying with old (size, mtime) -> returns cached value.
        fs::write(&file, b"xyz123").expect("overwrite temp file");
        let cached = cache.hash_file_cached(&path_str, 3, 1000).expect("cache hit");
        assert_eq!(cached, h1);

        // Query with new metadata -> recomputes digest.
        let h2 = cache.hash_file_cached(&path_str, 6, 2000).expect("hash 2");
        assert_ne!(h2, h1);
        assert_eq!(h2, sha256_bytes(b"xyz123"));

        let (created_ms, modified_ms, size) = file_timestamps_and_size(&path_str);
        assert!(created_ms.is_some());
        assert!(modified_ms.is_some());
        assert_eq!(size, Some(6));

        let _ = fs::remove_dir_all(&dir);
    }
}
