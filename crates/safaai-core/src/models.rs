use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const QUARANTINE_DIR_NAME: &str = ".safaai_quarantine";
pub const JOURNAL_FILE_NAME: &str = "journal.sqlite3";
/// Same-volume quarantine vault created next to (never inside) a target folder on a secondary drive/mount.
pub const VAULT_DIR_NAME: &str = ".safaai_vault";
/// Cross-drive evacuation vault created at the root of a spacious secondary fixed drive.
pub const CROSS_DRIVE_VAULT_NAME: &str = ".safaai_quarantine_vault";
pub const DEFAULT_QUARANTINE_DAYS: u64 = 30;
pub const DEFAULT_STALE_INSTALLER_DAYS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub root: PathBuf,
    pub max_depth: Option<usize>,
    pub stale_installer_days: u64,
    pub include_grouping: bool,
    pub enable_lossless_compression: bool,
    pub detect_rebuildable_caches: bool,
    pub quarantine_retention_days: u64,
}

impl ScanConfig {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_depth: None,
            stale_installer_days: DEFAULT_STALE_INSTALLER_DAYS,
            include_grouping: true,
            enable_lossless_compression: true,
            detect_rebuildable_caches: true,
            quarantine_retention_days: DEFAULT_QUARANTINE_DAYS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScannedFile {
    pub path: PathBuf,
    pub rel_path: PathBuf,
    pub file_name: String,
    pub extension: String,
    pub size: u64,
    pub modified_unix_secs: i64,
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RebuildableCacheDir {
    pub path: PathBuf,
    pub rel_path: PathBuf,
    pub project_dir: PathBuf,
    pub cache_kind: String,
    pub size: u64,
    pub modified_unix_secs: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub total_files_seen: usize,
    pub eligible_files: usize,
    pub total_bytes_eligible: u64,
    pub bytes_read_for_hashing: u64,
    pub empty_files_skipped: usize,
    pub symlinks_skipped: usize,
    pub cloud_placeholders_skipped: usize,
    pub transient_or_system_skipped: usize,
    pub protected_dirs_skipped: usize,
    pub permission_errors_skipped: usize,
    pub scan_duration_ms: u128,
    #[serde(default)]
    pub walk_ms: f64,
    #[serde(default)]
    pub dedupe_ms: f64,
    #[serde(default)]
    pub archive_twin_ms: f64,
    #[serde(default)]
    pub compress_probe_ms: f64,
    #[serde(default)]
    pub stage1_size_candidates: usize,
    #[serde(default)]
    pub stage2_edge_candidates: usize,
    #[serde(default)]
    pub stage3_full_hashed: usize,
    #[serde(default)]
    pub content_ai_classified: usize,
}

impl ScanStats {
    /// Percentage of eligible file bytes avoided during deduplication thanks to 3-stage filtering.
    pub fn io_saved_percent(&self) -> f64 {
        if self.total_bytes_eligible == 0 {
            return 100.0;
        }
        let read = self.bytes_read_for_hashing.min(self.total_bytes_eligible) as f64;
        let total = self.total_bytes_eligible as f64;
        ((total - read) / total) * 100.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub blake3_hash: String,
    pub file_size: u64,
    pub keeper: ScannedFile,
    pub duplicates: Vec<ScannedFile>,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionKind {
    QuarantineDuplicate {
        keeper_path: PathBuf,
    },
    QuarantineExtractedArchive {
        extracted_dir: PathBuf,
    },
    QuarantineSupersededVersion {
        newer_path: PathBuf,
    },
    QuarantineStaleInstaller {
        age_days: u64,
    },
    CleanRebuildableCache {
        cache_kind: String,
        project_dir: PathBuf,
    },
    CompressLossless {
        category: Option<String>,
        estimated_compressed_size: u64,
        savings_bytes: u64,
        transparent_ntfs: bool,
    },
    OrganizeIntoGroup {
        category: String,
    },
}

impl ActionKind {
    pub fn label(&self) -> &'static str {
        match self {
            ActionKind::QuarantineDuplicate { .. } => "quarantine_duplicate",
            ActionKind::QuarantineExtractedArchive { .. } => "quarantine_extracted_archive",
            ActionKind::QuarantineSupersededVersion { .. } => "quarantine_superseded_version",
            ActionKind::QuarantineStaleInstaller { .. } => "quarantine_stale_installer",
            ActionKind::CleanRebuildableCache { .. } => "clean_rebuildable_cache",
            ActionKind::CompressLossless { .. } => "compress_lossless",
            ActionKind::OrganizeIntoGroup { .. } => "organize_into_group",
        }
    }

    pub fn is_quarantine(&self) -> bool {
        matches!(
            self,
            ActionKind::QuarantineDuplicate { .. }
                | ActionKind::QuarantineExtractedArchive { .. }
                | ActionKind::QuarantineSupersededVersion { .. }
                | ActionKind::QuarantineStaleInstaller { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedAction {
    pub seq: usize,
    pub source_path: PathBuf,
    pub proposed_dest_path: PathBuf,
    pub file_size: u64,
    pub modified_unix_secs: i64,
    pub blake3_hash: Option<String>,
    pub kind: ActionKind,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorySummary {
    pub category: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub target_root: PathBuf,
    pub created_at: DateTime<Utc>,
    pub stats: ScanStats,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub categories: Vec<CategorySummary>,
    pub actions: Vec<PlannedAction>,
    pub duplicate_bytes_reclaimable: u64,
    pub extracted_archive_bytes_reclaimable: u64,
    pub superseded_version_bytes_reclaimable: u64,
    pub stale_installer_bytes_reclaimable: u64,
    pub rebuildable_cache_bytes_reclaimable: u64,
    pub compression_bytes_reclaimable: u64,
    pub total_bytes_reclaimable: u64,
    pub duplicates_count: usize,
    pub extracted_archives_count: usize,
    pub superseded_versions_count: usize,
    pub stale_installers_count: usize,
    pub rebuildable_caches_count: usize,
    pub compressed_files_count: usize,
    pub organized_files_count: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStrategy {
    /// Automatically evacuates quarantine to a spacious secondary drive (e.g. D:\ / E:\) when target
    /// drive has < 10 GB free so target drive free space increases immediately while preserving 1-Click Undo!
    SmartAuto,
    /// Stores quarantine out-of-band on the same volume (`%LOCALAPPDATA%\Safaai\quarantine` or `<Drive>:\.safaai_vault`).
    #[default]
    SameDrive,
    /// Sends quarantined items straight to OS Recycle Bin / Trash so free disk space increases immediately
    /// even on single-drive PCs.
    OsRecycleBin,
}

/// Safe-by-default execution options: `Default::default()` ALWAYS uses `dry_run: true`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionOptions {
    pub dry_run: bool,
    pub retention_days: u64,
    pub verify_hashes_before_move: bool,
    pub quarantine_strategy: QuarantineStrategy,
}

impl Default for ExecutionOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            retention_days: DEFAULT_QUARANTINE_DAYS,
            verify_hashes_before_move: false,
            quarantine_strategy: QuarantineStrategy::SameDrive,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageSnapshot {
    pub active_bytes: u64,
    pub active_on_disk_bytes: u64,
    pub active_files: usize,
    pub quarantine_bytes: u64,
    pub quarantine_files: usize,
    pub legacy_bloat_bytes: u64,
    pub drive_free_bytes: Option<u64>,
    pub drive_total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub run_id: String,
    pub dry_run: bool,
    pub target_root: PathBuf,
    pub quarantine_dir: Option<PathBuf>,
    pub evacuated_to_drive: Option<PathBuf>,
    pub recycled_directly: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub actions_planned: usize,
    pub actions_applied: usize,
    pub actions_skipped: usize,
    pub bytes_cleaned: u64,
    pub physical_drive_bytes_freed: u64,
    pub duplicate_bytes_cleaned: u64,
    pub extracted_archive_bytes_cleaned: u64,
    pub superseded_bytes_cleaned: u64,
    pub stale_installer_bytes_cleaned: u64,
    pub cache_bytes_cleaned: u64,
    pub compression_bytes_saved: u64,
    pub files_organized: usize,
    pub files_compressed: usize,
    pub duplicates_quarantined: usize,
    pub extracted_archives_quarantined: usize,
    pub superseded_quarantined: usize,
    pub stale_installers_quarantined: usize,
    pub caches_cleaned: usize,
    pub before_storage: StorageSnapshot,
    pub after_storage: StorageSnapshot,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoReport {
    pub run_id: String,
    pub target_root: PathBuf,
    pub operations_restored: usize,
    pub files_decompressed: usize,
    pub collision_renames: usize,
    pub failed_operations: usize,
    pub bytes_restored: u64,
    pub before_storage: StorageSnapshot,
    pub after_storage: StorageSnapshot,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalRunSummary {
    pub run_id: String,
    pub target_root: PathBuf,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: String,
    pub bytes_cleaned: u64,
    pub files_affected: usize,
    pub quarantine_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeReport {
    pub dry_run: bool,
    pub runs_purged: usize,
    pub files_sent_to_os_trash: usize,
    pub bytes_purged: u64,
    pub warnings: Vec<String>,
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (s.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn format_bytes_exact(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else {
        format!("{} ({} B)", format_bytes(bytes), format_u64_commas(bytes))
    }
}
