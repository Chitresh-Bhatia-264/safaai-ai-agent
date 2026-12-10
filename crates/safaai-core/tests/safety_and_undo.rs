use std::collections::BTreeMap;
use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use safaai_core::{
    build_cleanup_plan, execute_plan, hash_file_blake3, seed_chaotic_downloads, undo_run,
    ExecutionOptions, ScanConfig, QUARANTINE_DIR_NAME,
};
use tempfile::TempDir;
use walkdir::WalkDir;

/// Snapshots every regular file outside `.safaai_quarantine` as `rel_path -> blake3_hex`.
fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    let mut it = WalkDir::new(root).follow_links(false).into_iter();
    while let Some(Ok(entry)) = it.next() {
        let p = entry.path();
        if p == root {
            continue;
        }
        if entry.file_type().is_dir() && entry.file_name().to_string_lossy() == QUARANTINE_DIR_NAME
        {
            it.skip_current_dir();
            continue;
        }
        if entry.file_type().is_file() {
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            let (hash, _) = hash_file_blake3(p).expect("hash file");
            map.insert(rel, hash);
        }
    }
    map
}

#[test]
fn dry_run_never_touches_disk_or_creates_quarantine() {
    let tmp = TempDir::new().unwrap();
    seed_chaotic_downloads(tmp.path()).unwrap();

    let before = snapshot_tree(tmp.path());

    let cfg = ScanConfig::new(tmp.path());
    let plan = build_cleanup_plan(&cfg).unwrap();
    assert!(!plan.actions.is_empty(), "Expected planned actions");

    // Default ExecutionOptions MUST be dry-run!
    let default_opts = ExecutionOptions::default();
    assert!(default_opts.dry_run);

    let report = execute_plan(&plan, &default_opts).unwrap();
    assert!(report.dry_run);
    assert_eq!(report.actions_applied, 0);
    assert!(
        !tmp.path().join(QUARANTINE_DIR_NAME).exists(),
        "Dry-run must not create .safaai_quarantine directory"
    );

    let after = snapshot_tree(tmp.path());
    assert_eq!(before, after, "Dry-run must leave every file untouched");
}

#[test]
fn three_stage_blake3_rejects_same_size_and_edge_collisions() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Two 32 KiB files sharing identical size, identical first 4 KiB, and identical last 4 KiB,
    // differing by a single byte at offset 16,384.
    let mut file_a = vec![0xABu8; 32 * 1024];
    let mut file_b = file_a.clone();
    file_a[16_384] = 0x01;
    file_b[16_384] = 0x02;

    fs::write(root.join("data_a.bin"), &file_a).unwrap();
    fs::write(root.join("data_b.bin"), &file_b).unwrap();

    // True duplicate pair: keeper selection must keep `clean_doc.pdf` over `clean_doc (1).pdf`
    let real_dup = vec![0x42u8; 24 * 1024];
    fs::write(root.join("clean_doc.pdf"), &real_dup).unwrap();
    fs::write(root.join("clean_doc (1).pdf"), &real_dup).unwrap();

    // Unique-size 512 KiB file: Stage 1 must skip reading its bytes entirely!
    let big_unique = vec![0x77u8; 512 * 1024];
    fs::write(root.join("unique_movie.mp4"), &big_unique).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();

    assert_eq!(plan.duplicate_groups.len(), 1);
    let grp = &plan.duplicate_groups[0];
    assert_eq!(grp.keeper.file_name, "clean_doc.pdf");
    assert_eq!(grp.duplicates.len(), 1);
    assert_eq!(grp.duplicates[0].file_name, "clean_doc (1).pdf");

    // Total bytes in folder = 32K + 32K + 24K + 24K + 512K = 624 KiB,
    // while Stage 1 avoided reading the 512 KiB unique file completely!
    assert!(
        plan.stats.bytes_read_for_hashing < 200 * 1024,
        "Expected 512 KiB unique file to skip disk reads, read {} bytes",
        plan.stats.bytes_read_for_hashing
    );
}

#[test]
fn apply_then_undo_restores_byte_for_byte_and_cleans_created_dirs() {
    let tmp = TempDir::new().unwrap();
    seed_chaotic_downloads(tmp.path()).unwrap();

    let before_files = snapshot_tree(tmp.path());

    let cfg = ScanConfig::new(tmp.path());
    let plan = build_cleanup_plan(&cfg).unwrap();
    assert!(plan.duplicates_count >= 3);
    assert!(plan.stale_installers_count >= 3);
    assert!(plan.organized_files_count >= 8);

    let apply_opts = ExecutionOptions {
        dry_run: false,
        retention_days: 30,
        verify_hashes_before_move: true,
        ..Default::default()
    };
    let apply_report = execute_plan(&plan, &apply_opts).unwrap();
    assert!(!apply_report.dry_run);
    assert_eq!(apply_report.actions_skipped, 0);
    assert!(apply_report.actions_applied > 10);

    // Protected transient download and nested Rust project must still sit untouched!
    assert!(tmp
        .path()
        .join("ubuntu-24.04-desktop-amd64.iso.crdownload")
        .exists());
    assert!(tmp
        .path()
        .join("extracted-rust-repo")
        .join("Cargo.toml")
        .exists());

    // Semantic folders must exist after Apply
    assert!(tmp.path().join("Bills & Receipts").is_dir());
    assert!(tmp.path().join("College Notes").is_dir());
    assert!(tmp.path().join("Internship & Career").is_dir());

    // Now trigger 1-click Undo!
    let undo_report = undo_run(tmp.path(), None).unwrap();
    assert_eq!(undo_report.failed_operations, 0);
    assert_eq!(
        undo_report.operations_restored,
        apply_report.actions_applied
    );

    // Every single file path & BLAKE3 hash must match pre-Apply snapshot 100%!
    let after_undo_files = snapshot_tree(tmp.path());
    assert_eq!(before_files, after_undo_files);

    // Empty category folders created by Apply must have been cleaned up on Undo!
    assert!(!tmp.path().join("Bills & Receipts").exists());
    assert!(!tmp.path().join("College Notes").exists());
    assert!(!tmp.path().join("Internship & Career").exists());
}

#[test]
fn undo_collision_never_overwrites_new_user_file() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let orig_bytes = b"ORIGINAL_OCTOBER_BILL_PDF_CONTENT_12345";
    let bill_path = root.join("electricity_bill.pdf");
    fs::write(&bill_path, orig_bytes).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let apply_report = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(apply_report.actions_applied, 1);
    assert!(!bill_path.exists());

    // Simulate user downloading a brand-new file at the same original path before hitting Undo
    let new_user_bytes = b"BRAND_NEW_NOVEMBER_BILL_DO_NOT_OVERWRITE";
    fs::write(&bill_path, new_user_bytes).unwrap();

    let undo_report = undo_run(root, Some(&apply_report.run_id)).unwrap();
    assert_eq!(undo_report.operations_restored, 1);
    assert_eq!(undo_report.collision_renames, 1);
    assert_eq!(undo_report.failed_operations, 0);

    // Original path STILL holds the new file untouched!
    assert_eq!(fs::read(&bill_path).unwrap(), new_user_bytes);

    // Restored file exists alongside it with `restored-` suffix and exact original bytes!
    let restored_entries: Vec<PathBuf> = fs::read_dir(root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.contains("restored-"))
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(restored_entries.len(), 1);
    assert_eq!(fs::read(&restored_entries[0]).unwrap(), orig_bytes);
}

#[test]
fn toctou_skips_file_modified_after_scan() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let file_path = root.join("college_notes.pdf");
    fs::write(&file_path, b"INITIAL_NOTES_VERSION_1").unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(plan.actions.len(), 1);

    // Mutate file content & size after scan but before apply!
    fs::write(
        &file_path,
        b"EDITED_BY_USER_AFTER_SCAN_MUST_NOT_TOUCH_123456",
    )
    .unwrap();

    let report = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.actions_applied, 0);
    assert_eq!(report.actions_skipped, 1);
    assert!(file_path.exists(), "Modified file must remain untouched");
}

#[test]
fn empty_files_and_portable_apps_are_never_quarantined() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Three 0-byte files must NEVER be treated as duplicates of each other
    fs::write(root.join("empty_a.txt"), b"").unwrap();
    fs::write(root.join("empty_b.txt"), b"").unwrap();
    fs::write(root.join("empty_c.txt"), b"").unwrap();

    // Portable Windows app folder containing .exe + .dll (even 120 days old!) must be skipped
    let portable_dir = root.join("BlenderPortable");
    fs::create_dir_all(&portable_dir).unwrap();
    let exe_path = portable_dir.join("blender.exe");
    let dll_path = portable_dir.join("python311.dll");
    {
        let mut f1 = File::create(&exe_path).unwrap();
        f1.write_all(b"PORTABLE_EXE_BINARY_DATA").unwrap();
        let old = SystemTime::now() - Duration::from_secs(120 * 86_400);
        f1.set_times(FileTimes::new().set_modified(old)).unwrap();

        let mut f2 = File::create(&dll_path).unwrap();
        f2.write_all(b"PORTABLE_DLL_BINARY_DATA").unwrap();
        f2.set_times(FileTimes::new().set_modified(old)).unwrap();
    }

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(plan.duplicates_count, 0);
    assert_eq!(plan.stale_installers_count, 0);
    assert_eq!(plan.stats.empty_files_skipped, 3);
    assert_eq!(plan.stats.protected_dirs_skipped, 1);
}
