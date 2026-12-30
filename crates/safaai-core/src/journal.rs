use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{Result, SafaaiError};
use crate::models::{
    JournalRunSummary, CROSS_DRIVE_VAULT_NAME, JOURNAL_FILE_NAME, QUARANTINE_DIR_NAME,
    VAULT_DIR_NAME,
};
use crate::safety::{ensure_private_dir, path_is_within, path_key};

#[derive(Debug, Clone)]
pub struct StoredOperation {
    pub op_id: i64,
    pub run_id: String,
    pub seq: usize,
    pub action_kind: String,
    pub source_path: PathBuf,
    pub dest_path: PathBuf,
    pub file_size: u64,
    pub blake3_hash: Option<String>,
    pub status: String,
}

pub struct Journal {
    conn: Connection,
}

/// Run header fields used to build and seal receipts.
#[derive(Debug, Clone)]
pub(crate) struct ReceiptHeader {
    pub run_id: String,
    pub target_root: String,
    pub created_at: String,
    pub expires_at: String,
    pub status: String,
    pub bytes_cleaned: u64,
    pub files_affected: usize,
    pub sealed_root: Option<String>,
}

impl Journal {
    /// Centralized app storage root (`%LOCALAPPDATA%\Safaai` on Windows, `~/.safaai` on Unix)
    /// so ZERO SQLite `.sqlite3` / `-wal` / `-shm` metadata files ever pollute or inflate the user's folder!
    pub fn app_data_root() -> PathBuf {
        if let Ok(custom) = std::env::var("SAFAAI_STATE_DIR") {
            if !custom.trim().is_empty() {
                let p = PathBuf::from(custom);
                if fs::create_dir_all(&p).is_ok() {
                    return p;
                }
            }
        }
        #[cfg(windows)]
        {
            if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
                if !local_app.trim().is_empty() {
                    let p = PathBuf::from(local_app).join("Safaai");
                    if fs::create_dir_all(&p).is_ok() {
                        return p;
                    }
                }
            }
        }
        for key in ["USERPROFILE", "HOME"] {
            if let Ok(home) = std::env::var(key) {
                if !home.trim().is_empty() {
                    let p = PathBuf::from(home).join(".safaai");
                    if fs::create_dir_all(&p).is_ok() {
                        return p;
                    }
                }
            }
        }
        let fallback = std::env::temp_dir().join("safaai_state");
        let _ = fs::create_dir_all(&fallback);
        fallback
    }

    /// Deterministic per-folder journal path stored OUTSIDE `target_root`.
    pub fn external_journal_dir(target_root: &Path) -> PathBuf {
        let key = path_key(target_root);
        let folder_id = &blake3::hash(key.as_bytes()).to_hex()[..20];
        Self::app_data_root().join("journals").join(folder_id)
    }

    pub fn journal_db_path(target_root: &Path) -> PathBuf {
        Self::external_journal_dir(target_root).join(JOURNAL_FILE_NAME)
    }

    /// External quarantine directory on the SAME drive/mount when possible (instant `O(1)` `fs::rename`),
    /// completely outside `target_root` so folder `Size on disk` strictly decreases!
    pub fn quarantine_root_for(target_root: &Path) -> PathBuf {
        let app_root = Self::app_data_root();
        let private_q = app_root.join("quarantine");
        if same_volume_or_device(target_root, &app_root) {
            // Best effort: per-user app data is already private on Windows; tighten `~/.safaai` on Unix.
            let _ = ensure_private_dir(&private_q);
            return private_q;
        }

        // For secondary drives / separate mounts (e.g. `E:\SomeFolder` on Windows or `/tmp` tmpfs vs `/home` ext4 on Linux),
        // place `.safaai_vault/quarantine` on the SAME volume/mount outside `target_root` for O(1) `fs::rename`.
        // The vault is only trusted once it is verified to be a real directory locked down to the current user
        // (drive roots grant `Authenticated Users: Modify` by default; `/tmp` is shared) — otherwise fall back.
        if let Some(mount_base) = same_mount_vault_base(target_root) {
            let vault_top = mount_base.join(VAULT_DIR_NAME);
            let vault = vault_top.join("quarantine");
            if ensure_private_dir(&vault_top).is_ok() && fs::create_dir_all(&vault).is_ok() {
                return vault;
            }
        }

        let _ = ensure_private_dir(&private_q);
        private_q
    }

    /// Returns `true` only if `quarantine_dir` has exactly the shape Safaai itself creates for `run_id`:
    /// `<app_data>/quarantine/runs/<run_id>`, `<vault_base>/.safaai_vault/quarantine/runs/<run_id>`, or
    /// `<drive_root>/.safaai_quarantine_vault/runs/<run_id>`. Journal rows pointing anywhere else are refused
    /// so a tampered journal cannot make Undo or Purge read from / trash arbitrary folders.
    pub fn is_trusted_quarantine_dir(
        quarantine_dir: &Path,
        run_id: &str,
        target_root: &Path,
    ) -> bool {
        if run_id.is_empty()
            || !run_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return false;
        }

        let name_eq = |p: Option<&Path>, want: &str| {
            p.and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(want))
                .unwrap_or(false)
        };

        if !name_eq(Some(quarantine_dir), run_id) {
            return false;
        }
        let Some(runs_dir) = quarantine_dir.parent() else {
            return false;
        };
        if !name_eq(Some(runs_dir), "runs") {
            return false;
        }
        let Some(base) = runs_dir.parent() else {
            return false;
        };

        // (a) Private per-user app data quarantine
        if path_is_within(quarantine_dir, &Self::app_data_root().join("quarantine")) {
            return true;
        }

        // (b) Same-volume vault: `<vault_base>/.safaai_vault/quarantine`, where `<vault_base>` is the
        //     target's own volume root (Windows) or the target's parent (Unix).
        if name_eq(Some(base), "quarantine") && name_eq(base.parent(), VAULT_DIR_NAME) {
            let vault_base = base.parent().and_then(Path::parent);
            let expected_base = same_mount_vault_base(target_root);
            if let (Some(vb), Some(eb)) = (vault_base, expected_base) {
                if path_key(vb) == path_key(&eb) {
                    return true;
                }
            }
        }

        // (c) Cross-drive evacuation vault at a filesystem root: `<X:\>\.safaai_quarantine_vault`
        if name_eq(Some(base), CROSS_DRIVE_VAULT_NAME) {
            return base.parent().is_some_and(|root| root.parent().is_none());
        }

        false
    }

    /// Cleans up leftover v0.1/v0.2 `<target_root>/.safaai_quarantine` metadata bloat (`journal.sqlite3`,
    /// `-wal`, `-shm`, `HOW_TO_RESTORE.txt`) if no active quarantined user files remain inside it!
    pub fn cleanup_legacy_in_folder_bloat(target_root: &Path) {
        let legacy_q = target_root.join(QUARANTINE_DIR_NAME);
        if !legacy_q.exists() {
            return;
        }

        // Check if `legacy_q/runs` contains any actual quarantined user files/dirs
        let runs_dir = legacy_q.join("runs");
        if runs_dir.exists() {
            if let Ok(run_entries) = fs::read_dir(&runs_dir) {
                for r in run_entries.flatten() {
                    let rp = r.path();
                    if rp.is_dir() {
                        if fs::read_dir(&rp)
                            .map(|mut it| it.next().is_some())
                            .unwrap_or(false)
                        {
                            // Active legacy quarantined files still exist; leave intact until undone/purged
                            return;
                        } else {
                            let _ = fs::remove_dir(&rp);
                        }
                    }
                }
            }
            let _ = fs::remove_dir(&runs_dir);
        }

        // Safe to remove legacy SQLite journal / WAL / README bloat from inside `target_root`!
        for meta_file in [
            "HOW_TO_RESTORE.txt",
            "journal.sqlite3",
            "journal.sqlite3-wal",
            "journal.sqlite3-shm",
            "journal.sqlite3-journal",
        ] {
            let _ = fs::remove_file(legacy_q.join(meta_file));
        }
        let _ = fs::remove_dir(&legacy_q);
    }

    pub fn open_or_create(target_root: &Path) -> Result<Self> {
        Self::cleanup_legacy_in_folder_bloat(target_root);
        let j_dir = Self::external_journal_dir(target_root);
        fs::create_dir_all(&j_dir)?;

        let db_path = j_dir.join(JOURNAL_FILE_NAME);
        let conn = Connection::open(db_path)?;
        let journal = Self { conn };
        journal.init_schema()?;
        Ok(journal)
    }

    pub fn open_existing(target_root: &Path) -> Result<Self> {
        let ext_db = Self::journal_db_path(target_root);
        if ext_db.exists() {
            let conn = Connection::open(ext_db)?;
            let journal = Self { conn };
            journal.init_schema()?;
            return Ok(journal);
        }

        // SECURITY: a legacy in-folder `<target>/.safaai_quarantine/journal.sqlite3` is deliberately NOT
        // opened. Anything inside the target folder can be planted (e.g. extracted from a downloaded zip),
        // and trusting it let `undo` move attacker-chosen files to attacker-chosen paths.
        Err(SafaaiError::JournalNotFound(target_root.to_path_buf()))
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        self.conn.pragma_update(None, "journal_mode", "WAL")?;
        self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        self.conn.pragma_update(None, "foreign_keys", "ON")?;

        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                target_root TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL,
                bytes_cleaned INTEGER NOT NULL DEFAULT 0,
                files_affected INTEGER NOT NULL DEFAULT 0,
                quarantine_dir TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS operations (
                op_id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                seq INTEGER NOT NULL,
                action_kind TEXT NOT NULL,
                source_path TEXT NOT NULL,
                dest_path TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                blake3_hash TEXT,
                status TEXT NOT NULL,
                error_msg TEXT,
                applied_at TEXT,
                undone_at TEXT
            );

            CREATE TABLE IF NOT EXISTS created_dirs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                dir_path TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ops_run_seq ON operations(run_id, seq);
            CREATE INDEX IF NOT EXISTS idx_dirs_run ON created_dirs(run_id, id);
            ",
        )?;

        // v0.4 migration: receipt seal column (older journals simply have unsealed runs).
        let has_receipt_root: bool = self
            .conn
            .prepare("SELECT 1 FROM pragma_table_info('runs') WHERE name = 'receipt_root'")?
            .exists([])?;
        if !has_receipt_root {
            self.conn
                .execute_batch("ALTER TABLE runs ADD COLUMN receipt_root TEXT;")?;
        }

        Ok(())
    }

    /// Raw run header exactly as stored (string timestamps keep the receipt seal reproducible).
    pub(crate) fn receipt_header(&self, run_id: &str) -> Result<ReceiptHeader> {
        self.conn
            .query_row(
                "SELECT run_id, target_root, created_at, expires_at, status, bytes_cleaned,
                        files_affected, receipt_root
                 FROM runs WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok(ReceiptHeader {
                        run_id: row.get(0)?,
                        target_root: row.get(1)?,
                        created_at: row.get(2)?,
                        expires_at: row.get(3)?,
                        status: row.get(4)?,
                        bytes_cleaned: row.get::<_, i64>(5)?.max(0) as u64,
                        files_affected: row.get::<_, i64>(6)?.max(0) as usize,
                        sealed_root: row.get(7)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| SafaaiError::RunNotFound(run_id.to_string()))
    }

    /// Every operation of a run in write order, for receipts.
    pub(crate) fn receipt_ops(&self, run_id: &str) -> Result<Vec<crate::receipt::ReceiptOp>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, action_kind, source_path, dest_path, file_size, blake3_hash, status
             FROM operations WHERE run_id = ?1 ORDER BY op_id ASC",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let status: String = row.get(6)?;
            Ok(crate::receipt::ReceiptOp {
                seq: row.get::<_, i64>(0)?.max(0) as usize,
                action: row.get(1)?,
                source: row.get(2)?,
                destination: row.get(3)?,
                size: row.get::<_, i64>(4)?.max(0) as u64,
                blake3: row.get(5)?,
                applied: status == "applied" || status == "undone",
                status,
            })
        })?;
        let mut ops = Vec::new();
        for r in rows {
            ops.push(r?);
        }
        Ok(ops)
    }

    pub fn insert_run(
        &self,
        run_id: &str,
        target_root: &Path,
        created_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        quarantine_dir: &Path,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO runs (run_id, target_root, created_at, expires_at, status, quarantine_dir)
             VALUES (?1, ?2, ?3, ?4, 'applying', ?5)",
            params![
                run_id,
                target_root.to_string_lossy().as_ref(),
                created_at.to_rfc3339(),
                expires_at.to_rfc3339(),
                quarantine_dir.to_string_lossy().as_ref(),
            ],
        )?;
        Ok(())
    }

    pub fn finalize_run(
        &self,
        run_id: &str,
        status: &str,
        bytes_cleaned: u64,
        files_affected: usize,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE runs
             SET status = ?2, bytes_cleaned = ?3, files_affected = ?4
             WHERE run_id = ?1",
            params![run_id, status, bytes_cleaned as i64, files_affected as i64],
        )?;

        // Seal the run: the receipt root commits to every operation exactly as it finished.
        let header = self.receipt_header(run_id)?;
        let ops = self.receipt_ops(run_id)?;
        let root = crate::receipt::compute_root(
            &header.run_id,
            &header.target_root,
            &header.created_at,
            &ops,
        );
        self.conn.execute(
            "UPDATE runs SET receipt_root = ?2 WHERE run_id = ?1",
            params![run_id, root],
        )?;
        Ok(())
    }

    pub fn update_run_status(&self, run_id: &str, status: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE runs SET status = ?2 WHERE run_id = ?1",
            params![run_id, status],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_pending_op(
        &self,
        run_id: &str,
        seq: usize,
        action_kind: &str,
        source_path: &Path,
        dest_path: &Path,
        file_size: u64,
        blake3_hash: Option<&str>,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO operations
             (run_id, seq, action_kind, source_path, dest_path, file_size, blake3_hash, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending')",
            params![
                run_id,
                seq as i64,
                action_kind,
                source_path.to_string_lossy().as_ref(),
                dest_path.to_string_lossy().as_ref(),
                file_size as i64,
                blake3_hash,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn mark_op_applied(&self, op_id: i64) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE operations SET status = 'applied', applied_at = ?2 WHERE op_id = ?1",
            params![op_id, now],
        )?;
        Ok(())
    }

    pub fn mark_op_applied_with_details(
        &self,
        op_id: i64,
        action_kind: &str,
        dest_path: &Path,
        blake3_hash: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE operations
             SET status = 'applied', action_kind = ?2, dest_path = ?3, blake3_hash = ?4, applied_at = ?5
             WHERE op_id = ?1",
            params![
                op_id,
                action_kind,
                dest_path.to_string_lossy().as_ref(),
                blake3_hash,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn mark_op_failed(&self, op_id: i64, err_msg: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE operations SET status = 'failed', error_msg = ?2 WHERE op_id = ?1",
            params![op_id, err_msg],
        )?;
        Ok(())
    }

    pub fn mark_op_undone(&self, op_id: i64) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE operations SET status = 'undone', undone_at = ?2 WHERE op_id = ?1",
            params![op_id, now],
        )?;
        Ok(())
    }

    pub fn record_created_dir(&self, run_id: &str, dir_path: &Path) -> Result<()> {
        self.conn.execute(
            "INSERT INTO created_dirs (run_id, dir_path) VALUES (?1, ?2)",
            params![run_id, dir_path.to_string_lossy().as_ref()],
        )?;
        Ok(())
    }

    pub fn get_created_dirs_reverse(&self, run_id: &str) -> Result<Vec<PathBuf>> {
        let mut stmt = self
            .conn
            .prepare("SELECT dir_path FROM created_dirs WHERE run_id = ?1 ORDER BY id DESC")?;
        let rows = stmt.query_map(params![run_id], |row| {
            let p: String = row.get(0)?;
            Ok(PathBuf::from(p))
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_runs(&self) -> Result<Vec<JournalRunSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT run_id, target_root, created_at, expires_at, status, bytes_cleaned, files_affected, quarantine_dir
             FROM runs
             ORDER BY rowid DESC",
        )?;

        let rows = stmt.query_map([], |row| {
            let run_id: String = row.get(0)?;
            let target_root: String = row.get(1)?;
            let created_s: String = row.get(2)?;
            let expires_s: String = row.get(3)?;
            let status: String = row.get(4)?;
            let bytes_cleaned: i64 = row.get(5)?;
            let files_affected: i64 = row.get(6)?;
            let quarantine_dir: String = row.get(7)?;

            let created_at = DateTime::parse_from_rfc3339(&created_s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let expires_at = DateTime::parse_from_rfc3339(&expires_s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());

            Ok(JournalRunSummary {
                run_id,
                target_root: PathBuf::from(target_root),
                created_at,
                expires_at,
                status,
                bytes_cleaned: bytes_cleaned.max(0) as u64,
                files_affected: files_affected.max(0) as usize,
                quarantine_dir: PathBuf::from(quarantine_dir),
            })
        })?;

        let mut runs = Vec::new();
        for r in rows {
            runs.push(r?);
        }
        Ok(runs)
    }

    pub fn resolve_run_for_undo(
        &self,
        requested_run_id: Option<&str>,
    ) -> Result<JournalRunSummary> {
        let runs = self.list_runs()?;
        if let Some(req_id) = requested_run_id {
            let found = runs
                .into_iter()
                .find(|r| r.run_id == req_id || r.run_id.starts_with(req_id))
                .ok_or_else(|| SafaaiError::RunNotFound(req_id.to_string()))?;

            if !matches!(
                found.status.as_str(),
                "applied" | "applying" | "partially_undone"
            ) {
                return Err(SafaaiError::RunNotUndoable(found.run_id, found.status));
            }
            return Ok(found);
        }

        runs.into_iter()
            .find(|r| {
                matches!(
                    r.status.as_str(),
                    "applied" | "applying" | "partially_undone"
                )
            })
            .ok_or_else(|| SafaaiError::RunNotFound("latest".to_string()))
    }

    pub fn get_applied_operations_reverse(&self, run_id: &str) -> Result<Vec<StoredOperation>> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id, run_id, seq, action_kind, source_path, dest_path, file_size, blake3_hash, status
             FROM operations
             WHERE run_id = ?1 AND status = 'applied'
             ORDER BY seq DESC, op_id DESC",
        )?;

        let rows = stmt.query_map(params![run_id], |row| {
            let op_id: i64 = row.get(0)?;
            let run_id: String = row.get(1)?;
            let seq: i64 = row.get(2)?;
            let action_kind: String = row.get(3)?;
            let source_path: String = row.get(4)?;
            let dest_path: String = row.get(5)?;
            let file_size: i64 = row.get(6)?;
            let blake3_hash: Option<String> = row.get(7)?;
            let status: String = row.get(8)?;

            Ok(StoredOperation {
                op_id,
                run_id,
                seq: seq.max(0) as usize,
                action_kind,
                source_path: PathBuf::from(source_path),
                dest_path: PathBuf::from(dest_path),
                file_size: file_size.max(0) as u64,
                blake3_hash,
                status,
            })
        })?;

        let mut ops = Vec::new();
        for r in rows {
            ops.push(r?);
        }
        Ok(ops)
    }

    pub fn count_remaining_applied_ops(&self, run_id: &str) -> Result<usize> {
        let count: Option<i64> = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE run_id = ?1 AND status = 'applied'",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(count.unwrap_or(0).max(0) as usize)
    }
}

#[cfg(windows)]
fn volume_root(p: &Path) -> Option<PathBuf> {
    let mut comps = p.components();
    let first = comps.next()?;
    let second = comps.next();
    match second {
        Some(sec) => {
            let mut out = PathBuf::new();
            out.push(first);
            out.push(sec);
            Some(out)
        }
        None => Some(PathBuf::from(first.as_os_str())),
    }
}

#[cfg(windows)]
fn same_volume_or_device(a: &Path, b: &Path) -> bool {
    match (volume_root(a), volume_root(b)) {
        (Some(va), Some(vb)) => path_key(&va) == path_key(&vb),
        _ => false,
    }
}

#[cfg(windows)]
fn same_mount_vault_base(target_root: &Path) -> Option<PathBuf> {
    volume_root(target_root)
}

#[cfg(not(windows))]
fn same_volume_or_device(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            return ma.dev() == mb.dev();
        }
    }
    let _ = (a, b);
    false
}

#[cfg(not(windows))]
fn same_mount_vault_base(target_root: &Path) -> Option<PathBuf> {
    target_root.parent().map(Path::to_path_buf)
}
