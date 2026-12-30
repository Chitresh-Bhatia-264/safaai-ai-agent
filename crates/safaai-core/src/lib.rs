pub mod bench;
pub mod compressor;
pub mod content_ai;
pub mod demo;
pub mod error;
pub mod executor;
pub mod hasher;
pub mod journal;
pub mod models;
pub mod planner;
pub mod policy;
pub mod receipt;
pub mod safety;
pub mod scanner;

pub use bench::{
    benchmark_folder, query_process_memory, seed_synthetic_workload, BenchmarkReport,
    IterationSample, ProcessMemoryStats,
};
pub use compressor::{
    apply_transparent_ntfs_compression, compress_file_verified_zip, decompress_verified_zip,
    detect_extracted_archive_twin, probe_lossless_compressibility, query_file_size_on_disk,
    query_volume_profile, remove_transparent_ntfs_compression, VolumeCompressionProfile,
};
pub use content_ai::peek_document_category;
pub use demo::{seed_chaotic_downloads, DemoSeedSummary};
pub use error::{Result, SafaaiError};
pub use executor::{
    capture_storage_snapshot, execute_plan, execute_plan_with_policy,
    find_spacious_secondary_drive, load_last_root_hint, purge_expired_quarantine,
    query_drive_space, undo_run, undo_run_with_policy,
};
pub use hasher::{
    find_exact_duplicates, find_exact_duplicates_detailed, hash_file_blake3, looks_like_copy_name,
    DedupeOutcome,
};
pub use journal::Journal;
pub use models::{
    format_bytes, format_bytes_exact, format_u64_commas, ActionKind, ApplyReport, CategorySummary,
    CleanupPlan, DuplicateGroup, ExecutionOptions, JournalRunSummary, PlannedAction, PurgeReport,
    QuarantineStrategy, RebuildableCacheDir, ScanConfig, ScanStats, ScannedFile, StorageSnapshot,
    UndoReport, DEFAULT_QUARANTINE_DAYS, DEFAULT_STALE_INSTALLER_DAYS, JOURNAL_FILE_NAME,
    QUARANTINE_DIR_NAME,
};
pub use planner::{
    build_cleanup_plan, build_cleanup_plan_with_policy, canonical_installer_family,
    classify_loose_file,
};
pub use policy::{EffectivePolicy, Policy};
pub use receipt::{
    build_receipt, render_markdown, verify_receipt_json, Integrity, Receipt, ReceiptCheck,
};
pub use scanner::scan_directory;
