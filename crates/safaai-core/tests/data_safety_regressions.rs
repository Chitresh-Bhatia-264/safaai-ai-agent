//! Regression tests for the high-severity data-safety findings of the v0.3.0 review:
//!   H1 — Recycle Bin removals were not journaled, so `undo` could not bring them back.
//!   H2 — "extracted zip twin" detection compared names only, quarantining zips that held unique data.
//!   H4 — duplicates were removed without re-checking that the kept copy still existed.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use safaai_core::{
    build_cleanup_plan, detect_extracted_archive_twin, execute_plan, ActionKind, ExecutionOptions,
    ScanConfig,
};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut zw = ZipWriter::new(File::create(path).unwrap());
    for (name, body) in entries {
        zw.start_file(*name, SimpleFileOptions::default()).unwrap();
        zw.write_all(body).unwrap();
    }
    zw.finish().unwrap();
}

/// Deterministic incompressible bytes so compaction never interferes with the assertions.
fn noise(seed: &str, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    blake3::Hasher::new()
        .update(seed.as_bytes())
        .finalize_xof()
        .fill(&mut v);
    v
}

#[test]
fn ds_01_zip_twin_requires_identical_content() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ledger = noise("ledger", 3000);
    let notes = noise("notes", 1200);

    // (a) Genuine twin: every entry extracted beside it with identical bytes -> redundant.
    fs::create_dir_all(root.join("photos")).unwrap();
    fs::write(root.join("photos").join("ledger.csv"), &ledger).unwrap();
    fs::write(root.join("photos").join("notes.txt"), &notes).unwrap();
    write_zip(
        &root.join("photos.zip"),
        &[("ledger.csv", &ledger), ("notes.txt", &notes)],
    );
    assert_eq!(
        detect_extracted_archive_twin(&root.join("photos.zip")),
        Some(root.join("photos"))
    );

    // (b) Same names and sizes, different (older, unique) bytes -> must NOT be treated as redundant.
    fs::create_dir_all(root.join("backup-2024")).unwrap();
    fs::write(root.join("backup-2024").join("ledger.csv"), &ledger).unwrap();
    fs::write(root.join("backup-2024").join("notes.txt"), &notes).unwrap();
    let mut older = notes.clone();
    older[10] ^= 0xFF;
    write_zip(
        &root.join("backup-2024.zip"),
        &[("ledger.csv", &ledger), ("notes.txt", &older)],
    );
    assert_eq!(
        detect_extracted_archive_twin(&root.join("backup-2024.zip")),
        None
    );

    // (c) Only some entries extracted -> the rest exist nowhere else -> not redundant.
    fs::create_dir_all(root.join("partial")).unwrap();
    fs::write(root.join("partial").join("ledger.csv"), &ledger).unwrap();
    write_zip(
        &root.join("partial.zip"),
        &[("ledger.csv", &ledger), ("notes.txt", &notes)],
    );
    assert_eq!(
        detect_extracted_archive_twin(&root.join("partial.zip")),
        None
    );

    // (d) Absolute / drive-qualified / traversal entry names are never trusted.
    write_zip(
        &root.join("project-files.zip"),
        &[
            ("C:/Windows/win.ini", b"unique A"),
            ("/etc/hostname", b"unique B"),
            ("../escape.txt", b"unique C"),
        ],
    );
    assert_eq!(
        detect_extracted_archive_twin(&root.join("project-files.zip")),
        None
    );

    // End-to-end: only the genuine twin is planned for quarantine.
    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let twins: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| matches!(a.kind, ActionKind::QuarantineExtractedArchive { .. }))
        .map(|a| {
            a.source_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(twins, vec!["photos.zip".to_string()]);
}

#[test]
fn ds_02_duplicate_kept_when_its_surviving_copy_disappears() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let body = noise("dup", 8192);
    fs::write(root.join("contract.pdf"), &body).unwrap();
    fs::write(root.join("contract (1).pdf"), &body).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let (dup, keeper) = plan
        .actions
        .iter()
        .find_map(|a| match &a.kind {
            ActionKind::QuarantineDuplicate { keeper_path } => {
                Some((a.source_path.clone(), keeper_path.clone()))
            }
            _ => None,
        })
        .expect("duplicate planned");

    // The user deletes the "original" while the preview is open.
    fs::remove_file(&keeper).unwrap();

    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        dup.exists(),
        "the last remaining copy must never be removed"
    );
    assert!(
        rep.warnings.iter().any(|w| w.contains("surviving copy")),
        "{:?}",
        rep.warnings
    );
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn ds_03_recycle_bin_mode_is_journaled_and_undoable() {
    use safaai_core::{undo_run, QuarantineStrategy};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let body = noise("recycle", 16 * 1024);
    let dup = root.join("budget (1).xlsx");
    fs::write(root.join("budget.xlsx"), &body).unwrap();
    fs::write(&dup, &body).unwrap();

    let mut cfg = ScanConfig::new(root);
    cfg.include_grouping = false;
    let plan = build_cleanup_plan(&cfg).unwrap();
    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            quarantine_strategy: QuarantineStrategy::OsRecycleBin,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rep.recycled_directly);
    assert!(!dup.exists(), "duplicate should be in the Recycle Bin");
    assert!(
        rep.physical_drive_bytes_freed < body.len() as u64,
        "Recycle Bin is on the same drive: recycling must not be reported as freed space"
    );
    assert!(rep.warnings.iter().any(|w| w.contains("Recycle Bin")));

    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.failed_operations, 0, "{:?}", undo.warnings);
    assert!(undo.operations_restored >= 1);
    assert_eq!(fs::read(&dup).unwrap(), body, "restored byte-for-byte");
}
