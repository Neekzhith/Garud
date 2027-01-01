//! Tiered SQLite history in WAL mode.
//!
//! `ring_buffer` holds the newest samples. The downsampler folds them into
//! `raw_1s`, then builds `rollup_10s` and `rollup_1m` with min, max, and
//! average per series. A history query names the resolution it wants.

use std::collections::BTreeMap;
use std::path::Path;

use core_ipc::{
    AppRule, AuditEntry, BatterySample, CpuSample, DiskSample, EventKind, EventPin, FirewallMode,
    GpuSample, HistoryResolution, IntegrityLevel, MemorySample, NetworkSample, PeakTask,
    PeakTasks, ProcessRecord, RuleSet, RuleTarget, SignatureStatus, TelemetryFrame,
};
use rusqlite::{params, Connection, Row, ToSql};

const RAW_COLUMNS: &str = "ts_ms, cpu_pct, cpu_temp_c, ram_used_b, ram_total_b, \
compressed_cached_b, pagefile_used_b, gpu_pct, vram_used_b, vram_total_b, gpu_temp_c, \
disk_read_bps, disk_write_bps, net_down_bps, net_up_bps, battery_pct, on_ac, peaks_blob, process_count";

const RAW_TABLE_DEF: &str = "( \
ts_ms INTEGER PRIMARY KEY, \
cpu_pct REAL NOT NULL, \
cpu_temp_c REAL, \
ram_used_b INTEGER NOT NULL, \
ram_total_b INTEGER NOT NULL, \
compressed_cached_b INTEGER NOT NULL, \
pagefile_used_b INTEGER NOT NULL, \
gpu_pct REAL NOT NULL, \
vram_used_b INTEGER NOT NULL, \
vram_total_b INTEGER NOT NULL, \
gpu_temp_c REAL, \
disk_read_bps INTEGER NOT NULL, \
disk_write_bps INTEGER NOT NULL, \
net_down_bps INTEGER NOT NULL, \
net_up_bps INTEGER NOT NULL, \
battery_pct REAL, \
on_ac INTEGER, \
peaks_blob BLOB, \
process_count INTEGER NOT NULL DEFAULT 0 \
)";

const ROLLUP_TABLE_DEF: &str = "( \
bucket_ts INTEGER NOT NULL, \
series TEXT NOT NULL, \
min REAL NOT NULL, \
max REAL NOT NULL, \
avg REAL NOT NULL, \
PRIMARY KEY (bucket_ts, series) \
)";

/// Series kept in the rollup tables. The order matches the frame builder below.
const ROLLUP_SERIES: [&str; 17] = [
    "cpu_pct",
    "cpu_temp_c",
    "ram_used_b",
    "ram_total_b",
    "compressed_cached_b",
    "pagefile_used_b",
    "gpu_pct",
    "vram_used_b",
    "vram_total_b",
    "gpu_temp_c",
    "disk_read_bps",
    "disk_write_bps",
    "net_down_bps",
    "net_up_bps",
    "battery_pct",
    "on_ac",
    "process_count",
];

/// Most rows one history response returns.
const HISTORY_ROW_LIMIT: usize = 5000;

/// The two rollup tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollupTable {
    TenSeconds,
    Minute,
}

impl RollupTable {
    pub fn name(self) -> &'static str {
        match self {
            RollupTable::TenSeconds => "rollup_10s",
            RollupTable::Minute => "rollup_1m",
        }
    }
}

/// SQLite history store. One connection, shared behind a mutex.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens or creates the database and its schema.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        // Journal mode returns a row, so read it instead of using pragma_update.
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // Soft-cap WAL file at 64 MiB so long-running sessions never bloat disk.
        let _: i64 = conn.query_row("PRAGMA journal_size_limit = 67108864", [], |row| row.get(0))?;
        conn.busy_timeout(std::time::Duration::from_millis(2000))?;
        conn.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS ring_buffer {RAW_TABLE_DEF};
             CREATE TABLE IF NOT EXISTS raw_1s {RAW_TABLE_DEF};
             CREATE TABLE IF NOT EXISTS rollup_10s {ROLLUP_TABLE_DEF};
             CREATE TABLE IF NOT EXISTS rollup_1m {ROLLUP_TABLE_DEF};
             CREATE TABLE IF NOT EXISTS process_history (
                pid INTEGER NOT NULL,
                start_time_ms INTEGER NOT NULL,
                parent_pid INTEGER NOT NULL,
                image_path TEXT NOT NULL,
                command_line TEXT NOT NULL,
                working_directory TEXT NOT NULL,
                user_name TEXT NOT NULL,
                session_id INTEGER NOT NULL,
                integrity TEXT NOT NULL,
                signature TEXT NOT NULL,
                publisher TEXT,
                end_time_ms INTEGER,
                exit_code INTEGER,
                PRIMARY KEY (pid, start_time_ms)
             );
             CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target_pid INTEGER,
                accepted INTEGER NOT NULL,
                detail TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS disabled_apps (
                image_name TEXT PRIMARY KEY
             );
                          CREATE TABLE IF NOT EXISTS disabled_publishers (
                publisher TEXT PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS firewall_rules (
                id TEXT PRIMARY KEY,
                app_path TEXT NOT NULL,
                publisher TEXT,
                mode TEXT NOT NULL,
                blocked TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                match_publisher INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS rollup_peaks (
                table_kind INTEGER NOT NULL,
                bucket_ts INTEGER NOT NULL,
                peaks_blob BLOB NOT NULL,
                PRIMARY KEY (table_kind, bucket_ts)
             );
             CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                detail TEXT NOT NULL,
                before_value TEXT,
                after_value TEXT
             );
             CREATE TABLE IF NOT EXISTS seen_apps (
                path_key TEXT PRIMARY KEY,
                first_seen_ms INTEGER NOT NULL
             );"))?;
        let _ = conn.execute("ALTER TABLE ring_buffer ADD COLUMN peaks_blob BLOB", []);
        let _ = conn.execute("ALTER TABLE raw_1s ADD COLUMN peaks_blob BLOB", []);
        let _ = conn.execute(
            "ALTER TABLE firewall_rules ADD COLUMN match_publisher INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE ring_buffer ADD COLUMN process_count INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE raw_1s ADD COLUMN process_count INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let store = Self { conn };
        let _ = store.seed_seen_apps_if_empty();
        Ok(store)
    }

    /// Seeds `seen_apps` once from existing valid `.exe` rows in `process_history`
    /// so currently installed apps do not flood `NewAppLaunched` on upgrade.
    pub fn seed_seen_apps_if_empty(&self) -> rusqlite::Result<usize> {
        let existing: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM seen_apps", [], |row| row.get(0))?;
        if existing > 0 {
            return Ok(0);
        }
        let mut stmt = self.conn.prepare(
            "SELECT image_path, MIN(start_time_ms) FROM process_history \
             WHERE image_path != '' GROUP BY image_path",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut inserted = 0usize;
        for row in rows {
            let (raw_path, first_ms) = row?;
            if let Some(key) = crate::activity_events::normalize_seen_exe_path(&raw_path) {
                inserted += self.conn.execute(
                    "INSERT OR IGNORE INTO seen_apps (path_key, first_seen_ms) VALUES (?1, ?2)",
                    params![key, first_ms],
                )?;
            }
        }
        Ok(inserted)
    }

    /// Loads all persisted normalized executable paths into memory.
    pub fn load_seen_apps(&self) -> rusqlite::Result<std::collections::HashSet<String>> {
        let mut stmt = self.conn.prepare("SELECT path_key FROM seen_apps")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Marks a normalized lowercase DOS `.exe` path as seen.
    /// Returns `true` when this path was genuinely new (first insertion).
    pub fn mark_app_seen(&self, path_key: &str, now_ms: i64) -> rusqlite::Result<bool> {
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO seen_apps (path_key, first_seen_ms) VALUES (?1, ?2)",
            params![path_key, now_ms],
        )?;
        Ok(changed > 0)
    }

    /// Stores one frame in the 1-second ring buffer.
    pub fn insert_frame(&self, frame: &TelemetryFrame) -> rusqlite::Result<()> {
        let peaks_blob = encode_peaks_compact(&frame.peaks);
        self.conn.execute(
            &format!(
                "INSERT OR REPLACE INTO ring_buffer ({RAW_COLUMNS}) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)"
            ),
            params![
                frame.timestamp_ms,
                f64::from(frame.cpu.usage_percent),
                frame.cpu.package_temp_c.map(f64::from),
                frame.memory.ram_used_bytes as i64,
                frame.memory.ram_total_bytes as i64,
                frame.memory.compressed_cached_bytes as i64,
                frame.memory.pagefile_used_bytes as i64,
                f64::from(frame.gpu.usage_percent),
                frame.gpu.vram_used_bytes as i64,
                frame.gpu.vram_total_bytes as i64,
                frame.gpu.temp_c.map(f64::from),
                frame.disk.read_bytes_per_sec as i64,
                frame.disk.write_bytes_per_sec as i64,
                frame.network.down_bytes_per_sec as i64,
                frame.network.up_bytes_per_sec as i64,
                frame.battery.percent.map(f64::from),
                frame.battery.on_ac_power.map(|on| if on { 1i64 } else { 0i64 }),
                peaks_blob,
                i64::from(frame.process_count),
            ],
        )?;
        Ok(())
    }

    /// Moves ring-buffer rows older than `before_ms` into `raw_1s`.
    pub fn fold_ring_to_raw(&self, before_ms: i64) -> rusqlite::Result<usize> {
        let moved = self.conn.execute(
            &format!(
                "INSERT OR REPLACE INTO raw_1s ({RAW_COLUMNS}) \
                 SELECT {RAW_COLUMNS} FROM ring_buffer WHERE ts_ms < ?1"
            ),
            params![before_ms],
        )?;
        self.conn
            .execute("DELETE FROM ring_buffer WHERE ts_ms < ?1", params![before_ms])?;
        Ok(moved)
    }

    /// Folds one completed bucket of `raw_1s` into a rollup table.
    pub fn rollup_bucket(
        &self,
        table: RollupTable,
        bucket_ts: i64,
        bucket_len_ms: i64,
    ) -> rusqlite::Result<()> {
        let end_ts = bucket_ts + bucket_len_ms;
        for series in ROLLUP_SERIES {
            let sql = format!(
                "SELECT MIN({series}), MAX({series}), AVG({series}) FROM raw_1s \
                 WHERE ts_ms >= ?1 AND ts_ms < ?2 AND {series} IS NOT NULL"
            );
            let (min, max, avg): (Option<f64>, Option<f64>, Option<f64>) =
                self.conn.query_row(&sql, params![bucket_ts, end_ts], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
            if let (Some(min), Some(max), Some(avg)) = (min, max, avg) {
                self.conn.execute(
                    &format!(
                        "INSERT OR REPLACE INTO {} (bucket_ts, series, min, max, avg) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        table.name()
                    ),
                    params![bucket_ts, series, min, max, avg],
                )?;
            }
        }
        let peak_blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT peaks_blob FROM raw_1s \
                 WHERE ts_ms >= ?1 AND ts_ms < ?2 AND peaks_blob IS NOT NULL \
                 ORDER BY (cpu_pct + gpu_pct * 0.5) DESC, ts_ms DESC LIMIT 1",
                params![bucket_ts, end_ts],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        if let Some(blob) = peak_blob {
            let kind_id: i64 = match table {
                RollupTable::TenSeconds => 1,
                RollupTable::Minute => 2,
            };
            self.conn.execute(
                "INSERT OR REPLACE INTO rollup_peaks (table_kind, bucket_ts, peaks_blob) \
                 VALUES (?1, ?2, ?3)",
                params![kind_id, bucket_ts, blob],
            )?;
        }
        Ok(())
    }

    /// Per-tick maintenance: fold the ring buffer and roll up the latest
    /// completed 10-second and 1-minute buckets. Idempotent.
    pub fn maintain(&self, now_ms: i64) -> rusqlite::Result<()> {
        self.fold_ring_to_raw(now_ms - 10_000)?;
        let bucket_10s = (now_ms - 10_000).div_euclid(10_000) * 10_000;
        self.rollup_bucket(RollupTable::TenSeconds, bucket_10s, 10_000)?;
        let bucket_1m = (now_ms - 60_000).div_euclid(60_000) * 60_000;
        self.rollup_bucket(RollupTable::Minute, bucket_1m, 60_000)?;
        Ok(())
    }

    /// Maximum rows deleted per table per `prune` call, so a large retention
    /// sweep never holds one transaction open.
    const PRUNE_BATCH_SIZE: i64 = 5_000;

    /// Deletes rows from `table` matching `where_clause` in bounded batches of
    /// `PRUNE_BATCH_SIZE` per transaction, until nothing matches. Each batch
    /// commits in autocommit mode, so a long retention sweep stays interruptible.
    fn prune_batched(
        conn: &Connection,
        table: &str,
        where_clause: &str,
        bound: &[&dyn ToSql],
    ) -> rusqlite::Result<()> {
        let sql = format!(
            "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {where_clause} LIMIT ?)",
        );
        loop {
            let changed = conn.execute(&sql, bound)?;
            if changed == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Retention ages for tables that keep dated rows.
    const EVENTS_RETENTION_DAYS: i64 = 30;
    const AUDIT_LOG_RETENTION_DAYS: i64 = 90;
    const PROCESS_HISTORY_RETENTION_DAYS: i64 = 30;

    /// Deletes rows past their retention age, in bounded batches per table.
    pub fn prune(&self, now_ms: i64, rollup_1m_retention_days: u32) -> rusqlite::Result<()> {
        let hour = 3_600_000i64;
        let day = 86_400_000i64;

        Self::prune_batched(
            &self.conn,
            "ring_buffer",
            "ts_ms < ?",
            &[&(now_ms - 60_000i64), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "raw_1s",
            "ts_ms < ?",
            &[&(now_ms - 24 * hour), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "rollup_10s",
            "bucket_ts < ?",
            &[&(now_ms - 7 * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "rollup_1m",
            "bucket_ts < ?",
            &[&(now_ms - i64::from(rollup_1m_retention_days) * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "rollup_peaks",
            "table_kind = ? AND bucket_ts < ?",
            &[&1i64, &(now_ms - 7 * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "rollup_peaks",
            "table_kind = ? AND bucket_ts < ?",
            &[&2i64, &(now_ms - i64::from(rollup_1m_retention_days) * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "events",
            "timestamp_ms < ?",
            &[&(now_ms - Self::EVENTS_RETENTION_DAYS * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "audit_log",
            "timestamp_ms < ?",
            &[&(now_ms - Self::AUDIT_LOG_RETENTION_DAYS * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Self::prune_batched(
            &self.conn,
            "process_history",
            "end_time_ms IS NOT NULL AND end_time_ms < ?",
            &[&(now_ms - Self::PROCESS_HISTORY_RETENTION_DAYS * day), &Self::PRUNE_BATCH_SIZE],
        )?;
        Ok(())
    }

    /// Runs a non-blocking `PRAGMA wal_checkpoint(PASSIVE)` and returns
    /// `(busy, log_frames, checkpointed_frames)`. Safe while the UI reads history.
    pub fn checkpoint_passive(&self) -> rusqlite::Result<(i32, i32, i32)> {
        self.conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` to shrink `.db-wal` cleanly on
    /// graceful shutdown or idle maintenance (never called during active UI reads).
    pub fn checkpoint_truncate(&self) -> rusqlite::Result<(i32, i32, i32)> {
        self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
    }

    /// Reads history for `[from_ms, to_ms]` from the table the caller asked
    /// for. A coarser request returns rollup rows even for a short span; a
    /// finer request reads `raw_1s` (and the live ring buffer) even for a long
    /// span.
    pub fn history(
        &self,
        from_ms: i64,
        to_ms: i64,
        resolution: HistoryResolution,
    ) -> rusqlite::Result<Vec<TelemetryFrame>> {
        if to_ms < from_ms {
            return Ok(Vec::new());
        }
        match resolution {
            HistoryResolution::Second => self.history_raw(from_ms, to_ms),
            HistoryResolution::TenSeconds => {
                self.history_rollup(RollupTable::TenSeconds, from_ms, to_ms)
            }
            HistoryResolution::Minute => {
                self.history_rollup(RollupTable::Minute, from_ms, to_ms)
            }
        }
    }

    /// Stores one process start record. A reused PID stays a separate row
    /// because `start_time_ms` is part of the key.
    pub fn insert_process_start(&self, record: &ProcessRecord) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO process_history (pid, start_time_ms, parent_pid, \
             image_path, command_line, working_directory, user_name, session_id, integrity, \
             signature, publisher, end_time_ms, exit_code) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                i64::from(record.pid),
                record.start_time_ms,
                i64::from(record.parent_pid),
                record.image_path,
                record.command_line,
                record.working_directory,
                record.user,
                i64::from(record.session_id),
                format!("{:?}", record.integrity),
                format!("{:?}", record.signature),
                record.publisher,
                record.end_time_ms,
                record.exit_code,
            ],
        )?;
        Ok(())
    }

    /// Records the stop time and exit code for the newest open row of `pid`.
    pub fn record_process_stop(
        &self,
        pid: u32,
        exit_code: Option<i64>,
        end_time_ms: i64,
    ) -> rusqlite::Result<usize> {
        self.conn.execute(
            "UPDATE process_history SET end_time_ms = ?2, exit_code = ?3 \
             WHERE pid = ?1 AND end_time_ms IS NULL",
            params![i64::from(pid), end_time_ms, exit_code],
        )
    }

    /// Lists processes active at any point during `[from_ms, to_ms]`, bounded
    /// to keep IPC responses safely under the 8 MiB pipe limit.
    pub fn list_process_history(
        &self,
        from_ms: i64,
        to_ms: i64,
        limit: usize,
    ) -> rusqlite::Result<Vec<ProcessRecord>> {
        if to_ms < from_ms || limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(2000) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT pid, start_time_ms, parent_pid, image_path, command_line, \
             working_directory, user_name, session_id, integrity, signature, publisher, \
             end_time_ms, exit_code \
             FROM process_history \
             WHERE start_time_ms <= ?2 AND (end_time_ms IS NULL OR end_time_ms >= ?1) \
             AND (end_time_ms IS NULL OR end_time_ms <= 4000000000000) \
             AND (lower(image_path) LIKE '%.exe' OR image_path IN ('System', 'Registry', 'Idle', 'Memory Compression')) \
             ORDER BY (end_time_ms IS NULL) DESC, start_time_ms DESC, pid ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![from_ms, to_ms, capped], |row| {
            let integrity_text: String = row.get(8)?;
            let signature_text: String = row.get(9)?;
            Ok(ProcessRecord {
                pid: row.get::<_, i64>(0)?.max(0) as u32,
                start_time_ms: row.get(1)?,
                parent_pid: row.get::<_, i64>(2)?.max(0) as u32,
                image_path: row.get(3)?,
                command_line: row.get(4)?,
                working_directory: row.get(5)?,
                user: row.get(6)?,
                session_id: row.get::<_, i64>(7)?.max(0) as u32,
                integrity: integrity_from_text(&integrity_text),
                signature: signature_from_text(&signature_text),
                publisher: row.get(10)?,
                end_time_ms: row.get(11)?,
                exit_code: row.get(12)?,
            })
        })?;
        rows.collect()
    }

    /// Returns the earliest recorded `start_time_ms` for `image_path` (case-insensitive).
    pub fn first_seen_ms_for_path(&self, image_path: &str) -> rusqlite::Result<Option<i64>> {
        if image_path.trim().is_empty() {
            return Ok(None);
        }
        self.conn.query_row(
            "SELECT MIN(start_time_ms) FROM process_history \
             WHERE image_path = ?1 COLLATE NOCASE AND start_time_ms > 0",
            params![image_path],
            |row| row.get(0),
        )
    }

    /// Closes rows left open by a previous daemon run and repairs legacy
    /// corrupted future `end_time_ms` timestamps written by mismatched ETW v2 offsets.
    pub fn close_open_processes(&self, now_ms: i64) -> rusqlite::Result<usize> {
        let _ = self.conn.execute(
            "UPDATE process_history SET end_time_ms = start_time_ms \
             WHERE end_time_ms > 4000000000000",
            [],
        )?;
        self.conn.execute(
            "UPDATE process_history SET end_time_ms = ?1 WHERE end_time_ms IS NULL",
            params![now_ms],
        )
    }

    pub fn insert_audit(&self, entry: &AuditEntry) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO audit_log (timestamp_ms, actor, action, target_pid, accepted, detail) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.timestamp_ms,
                entry.actor,
                entry.action,
                entry.target_pid.map(i64::from),
                if entry.accepted { 1i64 } else { 0i64 },
                entry.detail,
            ],
        )?;
        Ok(())
    }

    pub fn insert_disabled_app(&self, image_name: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO disabled_apps (image_name) VALUES (?1)",
            params![image_name],
        )?;
        Ok(())
    }

    pub fn remove_disabled_app(&self, image_name: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM disabled_apps WHERE lower(image_name) = lower(?1)",
            params![image_name],
        )?;
        Ok(())
    }

    pub fn insert_disabled_publisher(&self, publisher: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO disabled_publishers (publisher) VALUES (?1)",
            params![publisher],
        )?;
        Ok(())
    }

    pub fn remove_disabled_publisher(&self, publisher: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM disabled_publishers WHERE lower(publisher) = lower(?1)",
            params![publisher],
        )?;
        Ok(())
    }

    pub fn load_disabled_apps(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT image_name FROM disabled_apps ORDER BY image_name")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    pub fn load_disabled_publishers(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT publisher FROM disabled_publishers ORDER BY publisher")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Adds or replaces one firewall rule.
    pub fn save_rule(&self, rule: &AppRule) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO firewall_rules \
             (id, app_path, publisher, mode, blocked, enabled, match_publisher) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rule.id,
                rule.app_path,
                rule.publisher,
                mode_to_text(rule.mode),
                encode_blocked(&rule.blocked),
                if rule.enabled { 1i64 } else { 0i64 },
                if rule.match_publisher { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    /// Deletes one firewall rule by id.
    pub fn delete_rule(&self, id: &str) -> rusqlite::Result<()> {
        self.conn
            .execute("DELETE FROM firewall_rules WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Stores one privacy or tamper event with optional before/after values.
    pub fn insert_event(
        &self,
        pin: &EventPin,
        before: Option<&str>,
        after: Option<&str>,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO events (timestamp_ms, kind, subject, detail, before_value, after_value) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                pin.timestamp_ms,
                event_kind_to_text(pin.kind),
                pin.subject,
                pin.detail,
                before,
                after,
            ],
        )?;
        Ok(())
    }

    /// Deletes manual timeline pin(s) matching `(timestamp_ms, note)`.
    pub fn delete_manual_pin(&self, timestamp_ms: i64, note: &str) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM events WHERE kind = 'manual_pin' AND timestamp_ms = ?1 AND detail = ?2",
            params![timestamp_ms, note],
        )
    }

    /// Lists the newest 5,000 timeline pins in a time range, returned oldest first.
    pub fn list_events(&self, from_ms: i64, to_ms: i64) -> rusqlite::Result<Vec<EventPin>> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp_ms, kind, subject, detail FROM ( \
                SELECT id, timestamp_ms, kind, subject, detail FROM events \
                WHERE timestamp_ms >= ?1 AND timestamp_ms <= ?2 \
                ORDER BY timestamp_ms DESC, id DESC LIMIT 5000 \
             ) ORDER BY timestamp_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![from_ms, to_ms], |row| {
            let kind_text: String = row.get(1)?;
            Ok(EventPin {
                timestamp_ms: row.get(0)?,
                kind: event_kind_from_text(&kind_text),
                subject: row.get(2)?,
                detail: row.get(3)?,
            })
        })?;
        rows.collect()
    }

    /// Lists recent audit log entries, newest first.
    pub fn list_audit(&self) -> rusqlite::Result<Vec<AuditEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp_ms, actor, action, target_pid, accepted, detail \
             FROM audit_log ORDER BY timestamp_ms DESC, id DESC LIMIT 5000",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditEntry {
                timestamp_ms: row.get(0)?,
                actor: row.get(1)?,
                action: row.get(2)?,
                target_pid: row.get::<_, Option<i64>>(3)?.map(|pid| pid as u32),
                accepted: row.get::<_, i64>(4)? != 0,
                detail: row.get(5)?,
            })
        })?;
        rows.collect()
    }

    /// Loads all firewall rules into a schema-versioned set.
    pub fn load_rules(&self) -> rusqlite::Result<RuleSet> {
        let mut stmt = self.conn.prepare(
            "SELECT id, app_path, publisher, mode, blocked, enabled, match_publisher \
             FROM firewall_rules ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            let mode_text: String = row.get(3)?;
            let blocked_text: String = row.get(4)?;
            let enabled: i64 = row.get(5)?;
            let match_publisher: i64 = row.get(6)?;
            Ok(AppRule {
                id: row.get(0)?,
                app_path: row.get(1)?,
                publisher: row.get(2)?,
                mode: mode_from_text(&mode_text),
                blocked: decode_blocked(&blocked_text),
                enabled: enabled != 0,
                match_publisher: match_publisher != 0,
            })
        })?;
        let mut set = RuleSet::new_empty();
        for rule in rows {
            set.rules.push(rule?);
        }
        Ok(set)
    }

    fn history_raw(&self, from_ms: i64, to_ms: i64) -> rusqlite::Result<Vec<TelemetryFrame>> {
        let sql = format!(
            "SELECT {RAW_COLUMNS} FROM raw_1s WHERE ts_ms >= ?1 AND ts_ms <= ?2 \
             UNION ALL \
             SELECT {RAW_COLUMNS} FROM ring_buffer WHERE ts_ms >= ?1 AND ts_ms <= ?2 \
             ORDER BY ts_ms LIMIT ?3"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![from_ms, to_ms, HISTORY_ROW_LIMIT as i64],
            row_to_frame,
        )?;
        rows.collect()
    }

    fn history_rollup(
        &self,
        table: RollupTable,
        from_ms: i64,
        to_ms: i64,
    ) -> rusqlite::Result<Vec<TelemetryFrame>> {
        let limit = (HISTORY_ROW_LIMIT * ROLLUP_SERIES.len()) as i64;
        let sql = format!(
            "SELECT bucket_ts, series, avg FROM {} \
             WHERE bucket_ts >= ?1 AND bucket_ts <= ?2 ORDER BY bucket_ts LIMIT ?3",
            table.name()
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![from_ms, to_ms, limit], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, f64>(2)?,
            ))
        })?;

        let mut buckets: BTreeMap<i64, [Option<f64>; 17]> = BTreeMap::new();
        for row in rows {
            let (bucket_ts, series, avg) = row?;
            let Some(index) = ROLLUP_SERIES.iter().position(|name| *name == series) else {
                continue;
            };
            buckets.entry(bucket_ts).or_insert([None; 17])[index] = Some(avg);
        }

        let kind_id: i64 = match table {
            RollupTable::TenSeconds => 1,
            RollupTable::Minute => 2,
        };
        let mut peaks_map: BTreeMap<i64, PeakTasks> = BTreeMap::new();
        let mut peak_stmt = self.conn.prepare(
            "SELECT bucket_ts, peaks_blob FROM rollup_peaks \
             WHERE table_kind = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3 \
             ORDER BY bucket_ts LIMIT ?4",
        )?;
        let peak_rows = peak_stmt.query_map(
            params![kind_id, from_ms, to_ms, HISTORY_ROW_LIMIT as i64],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?;
        for pr in peak_rows {
            let (ts, blob) = pr?;
            peaks_map.insert(ts, decode_peaks(&blob));
        }

        Ok(buckets
            .into_iter()
            .map(|(bucket_ts, values)| {
                let peaks = peaks_map.remove(&bucket_ts).unwrap_or_default();
                frame_from_rollup(bucket_ts, &values, peaks)
            })
            .collect())
    }
}

/// Encodes up to top 3 tasks per subsystem into a compact binary blob for SQLite.
pub fn encode_peaks_compact(peaks: &PeakTasks) -> Option<Vec<u8>> {
    if peaks.cpu.is_empty()
        && peaks.memory.is_empty()
        && peaks.disk.is_empty()
        && peaks.net.is_empty()
        && peaks.gpu.is_empty()
        && peaks.gpu_adapters.iter().all(|a| a.is_empty())
    {
        return None;
    }

    fn write_list(buf: &mut Vec<u8>, items: &[PeakTask], limit: usize) {
        let count = items.len().min(limit) as u8;
        buf.push(count);
        for item in items.iter().take(count as usize) {
            buf.extend_from_slice(&item.pid.to_le_bytes());
            buf.extend_from_slice(&item.start_time_ms.to_le_bytes());
            buf.extend_from_slice(&item.value.to_le_bytes());
            let mut name_len = item.name.len().min(48);
            while name_len > 0 && !item.name.is_char_boundary(name_len) {
                name_len -= 1;
            }
            buf.push(name_len as u8);
            buf.extend_from_slice(&item.name.as_bytes()[..name_len]);
        }
    }

    let mut buf = Vec::with_capacity(512);
    buf.push(1); // version 1
    // Keep up to 6 entries (top 5 real apps + optional remainder row) so
    // paused history snapshots never drop `System / Kernel I/O` or other remainders.
    write_list(&mut buf, &peaks.cpu, 6);
    write_list(&mut buf, &peaks.memory, 6);
    write_list(&mut buf, &peaks.disk, 6);
    write_list(&mut buf, &peaks.net, 6);
    write_list(&mut buf, &peaks.gpu, 6);
    let adapters = peaks.gpu_adapters.len().min(4) as u8;
    buf.push(adapters);
    for list in peaks.gpu_adapters.iter().take(adapters as usize) {
        write_list(&mut buf, list, 6);
    }
    Some(buf)
}

/// Decodes a `peaks_blob` produced by `encode_peaks_compact`.
pub fn decode_peaks(bytes: &[u8]) -> PeakTasks {
    let mut cursor = 0usize;
    let take_u8 = |c: &mut usize| -> Option<u8> {
        let b = *bytes.get(*c)?;
        *c += 1;
        Some(b)
    };
    let take_slice = |c: &mut usize, n: usize| -> Option<&[u8]> {
        let end = c.checked_add(n)?;
        let s = bytes.get(*c..end)?;
        *c = end;
        Some(s)
    };
    let read_list = |c: &mut usize| -> Option<Vec<PeakTask>> {
        let count = take_u8(c)? as usize;
        let mut out = Vec::with_capacity(count.min(8));
        for _ in 0..count {
            let pid = u32::from_le_bytes(take_slice(c, 4)?.try_into().ok()?);
            let start_time_ms = i64::from_le_bytes(take_slice(c, 8)?.try_into().ok()?);
            let value = f64::from_le_bytes(take_slice(c, 8)?.try_into().ok()?);
            let nlen = take_u8(c)? as usize;
            let name_bytes = take_slice(c, nlen)?;
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            out.push(PeakTask {
                pid,
                start_time_ms,
                name,
                value,
            });
        }
        Some(out)
    };

    if take_u8(&mut cursor) != Some(1) {
        return PeakTasks::default();
    }
    let Some(cpu) = read_list(&mut cursor) else {
        return PeakTasks::default();
    };
    let Some(memory) = read_list(&mut cursor) else {
        return PeakTasks::default();
    };
    let Some(disk) = read_list(&mut cursor) else {
        return PeakTasks::default();
    };
    let Some(net) = read_list(&mut cursor) else {
        return PeakTasks::default();
    };
    let Some(gpu) = read_list(&mut cursor) else {
        return PeakTasks::default();
    };
    let mut gpu_adapters = Vec::new();
    if let Some(acount) = take_u8(&mut cursor) {
        for _ in 0..acount {
            if let Some(list) = read_list(&mut cursor) {
                gpu_adapters.push(list);
            }
        }
    }
    PeakTasks {
        cpu,
        memory,
        disk,
        net,
        gpu,
        gpu_adapters,
    }
}

fn get_u64(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    Ok(row.get::<_, i64>(index)?.max(0) as u64)
}

fn event_kind_to_text(kind: EventKind) -> &'static str {
    match kind {
        EventKind::WebcamAccess => "webcam_access",
        EventKind::MicrophoneAccess => "microphone_access",
        EventKind::LocationAccess => "location_access",
        EventKind::UnsignedLaunch => "unsigned_launch",
        EventKind::FirewallBlock => "firewall_block",
        EventKind::HostsFileEdit => "hosts_file_edit",
        EventKind::StartupEntryEdit => "startup_entry_edit",
        EventKind::BrowserExtensionChange => "browser_extension_change",
        EventKind::ResourceSpike => "resource_spike",
        EventKind::AppLaunchSummary => "app_launch_summary",
        EventKind::ManualPin => "manual_pin",
        EventKind::NewConnection => "new_connection",
        EventKind::CriticalTemp => "critical_temp",
        EventKind::AppUpdated => "app_updated",
        EventKind::NewAppLaunched => "new_app_launched",
        EventKind::DriverServiceChange => "driver_service_change",
    }
}

fn event_kind_from_text(text: &str) -> EventKind {
    match text {
        "webcam_access" => EventKind::WebcamAccess,
        "microphone_access" => EventKind::MicrophoneAccess,
        "location_access" => EventKind::LocationAccess,
        "unsigned_launch" => EventKind::UnsignedLaunch,
        "firewall_block" => EventKind::FirewallBlock,
        "hosts_file_edit" => EventKind::HostsFileEdit,
        "startup_entry_edit" => EventKind::StartupEntryEdit,
        "browser_extension_change" => EventKind::BrowserExtensionChange,
        "resource_spike" => EventKind::ResourceSpike,
        "app_launch_summary" => EventKind::AppLaunchSummary,
        "manual_pin" => EventKind::ManualPin,
        "new_connection" => EventKind::NewConnection,
        "critical_temp" => EventKind::CriticalTemp,
        "app_updated" => EventKind::AppUpdated,
        "new_app_launched" => EventKind::NewAppLaunched,
        "driver_service_change" => EventKind::DriverServiceChange,
        _ => EventKind::UnsignedLaunch,
    }
}

fn integrity_from_text(text: &str) -> IntegrityLevel {
    match text {
        "Untrusted" => IntegrityLevel::Untrusted,
        "Low" => IntegrityLevel::Low,
        "High" => IntegrityLevel::High,
        "System" => IntegrityLevel::System,
        _ => IntegrityLevel::Medium,
    }
}

fn signature_from_text(text: &str) -> SignatureStatus {
    match text {
        "Verified" => SignatureStatus::Verified,
        "Invalid" => SignatureStatus::Invalid,
        _ => SignatureStatus::Unsigned,
    }
}

fn mode_to_text(mode: FirewallMode) -> &'static str {
    match mode {
        FirewallMode::AllowAll => "allow_all",
        FirewallMode::BlockInternet => "block_internet",
        FirewallMode::LanOnly => "lan_only",
        FirewallMode::BlockRemoteEndpoint => "block_remote_endpoint",
    }
}

fn mode_from_text(text: &str) -> FirewallMode {
    match text {
        "block_internet" => FirewallMode::BlockInternet,
        "lan_only" => FirewallMode::LanOnly,
        "block_remote_endpoint" => FirewallMode::BlockRemoteEndpoint,
        _ => FirewallMode::AllowAll,
    }
}

fn encode_blocked(blocked: &[RuleTarget]) -> String {
    blocked
        .iter()
        .map(|target| match target {
            RuleTarget::Ip(value) => format!("ip\t{value}"),
            RuleTarget::Domain(value) => format!("domain\t{value}"),
            RuleTarget::Port(port) => format!("port\t{port}"),
        })
        .collect::<Vec<String>>()
        .join("\n")
}

fn decode_blocked(text: &str) -> Vec<RuleTarget> {
    text.lines()
        .filter_map(|line| {
            let (kind, value) = line.split_once('\t')?;
            match kind {
                "ip" => Some(RuleTarget::Ip(value.to_string())),
                "domain" => Some(RuleTarget::Domain(value.to_string())),
                "port" => value.parse::<u16>().ok().map(RuleTarget::Port),
                _ => None,
            }
        })
        .collect()
}

fn row_to_frame(row: &Row<'_>) -> rusqlite::Result<TelemetryFrame> {
    let on_ac: Option<i64> = row.get(16)?;
    let peaks_blob: Option<Vec<u8>> = row.get(17)?;
    let process_count = row.get::<_, Option<i64>>(18)?.unwrap_or(0).max(0) as u32;
    let peaks = peaks_blob
        .as_deref()
        .map(decode_peaks)
        .unwrap_or_default();
    Ok(TelemetryFrame {
        timestamp_ms: row.get(0)?,
        cpu: CpuSample {
            usage_percent: row.get::<_, f64>(1)? as f32,
            package_temp_c: row.get::<_, Option<f64>>(2)?.map(|v| v as f32),
            per_core_percent: Vec::new(),
        },
        memory: MemorySample {
            ram_used_bytes: get_u64(row, 3)?,
            ram_total_bytes: get_u64(row, 4)?,
            compressed_cached_bytes: get_u64(row, 5)?,
            pagefile_used_bytes: get_u64(row, 6)?,
        },
        gpu: GpuSample {
            usage_percent: row.get::<_, f64>(7)? as f32,
            vram_used_bytes: get_u64(row, 8)?,
            vram_total_bytes: get_u64(row, 9)?,
            temp_c: row.get::<_, Option<f64>>(10)?.map(|v| v as f32),
            adapters: Vec::new(),
        },
        disk: DiskSample {
            read_bytes_per_sec: get_u64(row, 11)?,
            write_bytes_per_sec: get_u64(row, 12)?,
            temp_c: None,
        },
        network: NetworkSample {
            down_bytes_per_sec: get_u64(row, 13)?,
            up_bytes_per_sec: get_u64(row, 14)?,
        },
        battery: BatterySample {
            percent: row.get::<_, Option<f64>>(15)?.map(|v| v as f32),
            on_ac_power: on_ac.map(|v| v != 0),
            charging: None,
            ..Default::default()
        },
        process_count,
        events: Vec::new(),
        peaks,
        enforcement_enabled: false,
        passive_bypass: false,
        monitoring_paused: false,
    })
}

fn frame_from_rollup(
    bucket_ts: i64,
    values: &[Option<f64>; 17],
    peaks: PeakTasks,
) -> TelemetryFrame {
    let value = |index: usize| values[index].unwrap_or(0.0);
    let f32_value = |index: usize| values[index].map(|v| v as f32);
    TelemetryFrame {
        timestamp_ms: bucket_ts,
        cpu: CpuSample {
            usage_percent: value(0) as f32,
            package_temp_c: f32_value(1),
            per_core_percent: Vec::new(),
        },
        memory: MemorySample {
            ram_used_bytes: value(2) as u64,
            ram_total_bytes: value(3) as u64,
            compressed_cached_bytes: value(4) as u64,
            pagefile_used_bytes: value(5) as u64,
        },
        gpu: GpuSample {
            usage_percent: value(6) as f32,
            vram_used_bytes: value(7) as u64,
            vram_total_bytes: value(8) as u64,
            temp_c: f32_value(9),
            adapters: Vec::new(),
        },
        disk: DiskSample {
            read_bytes_per_sec: value(10) as u64,
            write_bytes_per_sec: value(11) as u64,
            temp_c: None,
        },
        network: NetworkSample {
            down_bytes_per_sec: value(12) as u64,
            up_bytes_per_sec: value(13) as u64,
        },
        battery: BatterySample {
            percent: f32_value(14),
            on_ac_power: values[15].map(|v| v != 0.0),
            charging: None,
            ..Default::default()
        },
        process_count: value(16).round().max(0.0) as u32,
        events: Vec::new(),
        peaks,
        enforcement_enabled: false,
        passive_bypass: false,
        monitoring_paused: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "garud_store_test_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn sample_frame(ts_ms: i64) -> TelemetryFrame {
        TelemetryFrame {
            timestamp_ms: ts_ms,
            cpu: CpuSample {
                usage_percent: 25.0,
                package_temp_c: Some(55.0),
                per_core_percent: Vec::new(),
            },
            memory: MemorySample {
                ram_used_bytes: 1_000,
                ram_total_bytes: 4_000,
                compressed_cached_bytes: 100,
                pagefile_used_bytes: 50,
            },
            ..TelemetryFrame::default()
        }
    }

    #[test]
    fn history_reads_raw_table_for_second_resolution() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        store.insert_frame(&sample_frame(1_000_000)).expect("insert");
        store.fold_ring_to_raw(1_000_010).expect("fold");

        let frames = store
            .history(1_000_000, 1_000_000 + 60_000, HistoryResolution::Second)
            .expect("history");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].timestamp_ms, 1_000_000);
        assert!((frames[0].cpu.usage_percent - 25.0).abs() < 0.01);

        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn history_reads_rollup_for_ten_second_resolution() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        let bucket = 1_000_000i64 / 10_000 * 10_000;
        store.insert_frame(&sample_frame(bucket)).expect("insert");
        store.insert_frame(&sample_frame(bucket + 1000)).expect("insert");
        store.fold_ring_to_raw(bucket + 10_000).expect("fold");
        store
            .rollup_bucket(RollupTable::TenSeconds, bucket, 10_000)
            .expect("rollup");

        let frames = store
            .history(0, 100_000_000, HistoryResolution::TenSeconds)
            .expect("history over days");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].timestamp_ms, bucket);

        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn history_honors_the_requested_resolution() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        let bucket = 1_000_000i64 / 10_000 * 10_000;
        store.insert_frame(&sample_frame(bucket)).expect("insert");
        store.insert_frame(&sample_frame(bucket + 1000)).expect("insert");
        store.fold_ring_to_raw(bucket + 10_000).expect("fold");
        store
            .rollup_bucket(RollupTable::TenSeconds, bucket, 10_000)
            .expect("rollup");

        let raw = store
            .history(0, 100_000_000, HistoryResolution::Second)
            .expect("raw");
        assert_eq!(raw.len(), 2);

        let rolled = store
            .history(0, 100_000_000, HistoryResolution::TenSeconds)
            .expect("ten-second rollup");
        assert_eq!(rolled.len(), 1);
        assert_eq!(rolled[0].timestamp_ms, bucket);

        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn prune_drops_rows_past_retention() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        let old = 1_000_000i64;
        store.insert_frame(&sample_frame(old)).expect("insert");
        store.fold_ring_to_raw(old + 1).expect("fold");
        let now = old + 10 * 86_400_000;
        store.prune(now, 365).expect("prune");

        let frames = store
            .history(old - 1000, old + 1000, HistoryResolution::Second)
            .expect("history");
        assert!(frames.is_empty());

        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn peak_tasks_round_trips_in_raw_and_rollup_and_stays_compact() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        let bucket = 2_000_000i64 / 10_000 * 10_000;
        let mut frame = sample_frame(bucket + 1000);
        frame.cpu.usage_percent = 91.0;
        frame.peaks = PeakTasks {
            cpu: vec![PeakTask {
                pid: 4242,
                start_time_ms: 1_990_000,
                name: "rustc.exe".to_string(),
                value: 89.2,
            }],
            memory: vec![PeakTask {
                pid: 100,
                start_time_ms: 1_500_000,
                name: "chrome.exe".to_string(),
                value: 1_500_000_000.0,
            }],
            disk: vec![],
            net: vec![],
            gpu: vec![],
            gpu_adapters: vec![],
        };
        let blob = encode_peaks_compact(&frame.peaks).expect("blob");
        assert!(blob.len() < 120, "blob should stay compact, got {}", blob.len());

        store.insert_frame(&frame).expect("insert");
        store.fold_ring_to_raw(bucket + 10_000).expect("fold");
        store
            .rollup_bucket(RollupTable::TenSeconds, bucket, 10_000)
            .expect("rollup");

        let raw_hist = store
            .history(bucket, bucket + 5_000, HistoryResolution::Second)
            .expect("raw");
        assert_eq!(raw_hist[0].peaks.cpu.len(), 1);
        assert_eq!(raw_hist[0].peaks.cpu[0].name, "rustc.exe");

        let rollup_hist = store
            .history(0, 100_000_000, HistoryResolution::TenSeconds)
            .expect("rollup hist");
        assert_eq!(rollup_hist[0].peaks.cpu[0].pid, 4242);

        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn list_events_returns_newest_5000_in_ascending_order() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        store.conn.execute_batch("BEGIN").expect("begin");
        for i in 0..5005i64 {
            let pin = EventPin {
                timestamp_ms: 1_000_000 + i,
                kind: EventKind::ManualPin,
                subject: format!("s{i}"),
                detail: format!("d{i}"),
            };
            store.insert_event(&pin, None, None).expect("insert event");
        }
        store.conn.execute_batch("COMMIT").expect("commit");

        let events = store.list_events(0, 2_000_000).expect("list events");
        assert_eq!(events.len(), 5000);
        assert_eq!(events[0].timestamp_ms, 1_000_005);
        assert_eq!(events[0].subject, "s5");
        assert_eq!(events[4999].timestamp_ms, 1_005_004);
        assert_eq!(events[4999].subject, "s5004");

        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn wal_checkpoint_passive_and_truncate_succeed_on_temp_db() {
        let dir = std::env::temp_dir().join(format!(
            "garud_wal_ckpt_{}_{}",
            std::process::id(),
            1u32
        ));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("test.db");
        let store = Store::open(&db).expect("open store");
        let mut frame = TelemetryFrame::default();
        frame.timestamp_ms = 1_700_000_000_000;
        store.insert_frame(&frame).expect("insert");
        let (busy_p, log_p, ckpt_p) = store.checkpoint_passive().expect("passive ckpt");
        assert!(busy_p >= 0 && log_p >= 0 && ckpt_p >= 0);
        let (busy_t, log_t, ckpt_t) = store.checkpoint_truncate().expect("truncate ckpt");
        assert!(busy_t >= 0 && log_t >= 0 && ckpt_t >= 0);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seen_apps_seeds_valid_exes_and_marks_first_seen_once() {
        let path = temp_db_path();
        let store = Store::open(&path).expect("open store");
        let rec = ProcessRecord {
            pid: 100,
            parent_pid: 4,
            image_path: r"C:\Apps\Existing.exe".to_string(),
            command_line: String::new(),
            working_directory: String::new(),
            start_time_ms: 1_000,
            end_time_ms: None,
            exit_code: None,
            user: String::new(),
            session_id: 1,
            integrity: IntegrityLevel::Medium,
            signature: SignatureStatus::Verified,
            publisher: Some("Acme".to_string()),
        };
        let legacy = ProcessRecord {
            pid: 101,
            image_path: r"Device\HarddiskVolume3\Windows\System32\conhos".to_string(),
            ..rec.clone()
        };
        store.insert_process_start(&rec).expect("insert valid");
        store.insert_process_start(&legacy).expect("insert legacy");

        let seeded = store.seed_seen_apps_if_empty().expect("seed");
        assert_eq!(seeded, 1);
        let loaded = store.load_seen_apps().expect("load");
        assert!(loaded.contains(r"c:\apps\existing.exe"));
        assert!(!store.mark_app_seen(r"c:\apps\existing.exe", 2_000).expect("dup"));
        assert!(store.mark_app_seen(r"c:\apps\brandnew.exe", 2_000).expect("first"));
        assert!(!store.mark_app_seen(r"c:\apps\brandnew.exe", 3_000).expect("second"));

        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
