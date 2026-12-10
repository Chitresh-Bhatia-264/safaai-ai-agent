use std::fs;
use std::path::Path;

use safaai_core::{
    build_cleanup_plan, execute_plan, hash_file_blake3, undo_run, ExecutionOptions, Journal,
    SafaaiError, ScanConfig,
};
use tempfile::TempDir;

#[test]
fn edge_01_unicode_hinglish_emoji_and_spaces_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let payload = vec![0x5Au8; 16 * 1024];
    let keep_name = "बिजली_bill_2026 🚀 [final].pdf";
    let dup_name = "बिजली_bill_2026 🚀 [final] (1).pdf";

    fs::write(root.join(keep_name), &payload).unwrap();
    fs::write(root.join(dup_name), &payload).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(plan.duplicates_count, 1);
    assert_eq!(plan.duplicate_groups[0].keeper.file_name, keep_name);

    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.actions_applied, 2); // 1 dup quarantined + 1 keeper grouped into Bills & Receipts

    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.failed_operations, 0);
    assert!(root.join(keep_name).exists());
    assert!(root.join(dup_name).exists());
}

#[test]
fn edge_02_case_insensitive_destination_collision_never_overwrites() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let existing_dir = root.join("Bills & Receipts");
    fs::create_dir_all(&existing_dir).unwrap();
    fs::write(existing_dir.join("invoice.pdf"), b"EXISTING_INVOICE_V1").unwrap();

    // Uppercase filename in root colliding with lowercase existing destination
    fs::write(root.join("INVOICE.pdf"), b"NEW_ROOT_INVOICE_V2").unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.actions_applied, 1);

    assert_eq!(
        fs::read(existing_dir.join("invoice.pdf")).unwrap(),
        b"EXISTING_INVOICE_V1"
    );
    assert_eq!(
        fs::read(existing_dir.join("INVOICE (2).pdf")).unwrap(),
        b"NEW_ROOT_INVOICE_V2"
    );
}

#[test]
fn edge_03_dotfiles_lockfiles_and_extensionless_files_safety() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(root.join(".env"), b"SECRET_KEY=12345").unwrap();
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    fs::write(root.join("~$open_word_doc.docx"), b"LOCKDATA").unwrap();
    fs::write(root.join("movie_download.mp4.part"), b"PARTIAL_STREAM").unwrap();
    fs::write(root.join("LICENSE"), b"MIT License text").unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(plan.actions.len(), 0, "None of these files should be moved");
    assert_eq!(plan.stats.transient_or_system_skipped, 4);
}

#[test]
fn edge_04_deceptive_copy_filenames_with_different_bytes_not_deduped() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Mirrors real-world `downl` folder: `(4)` and `_Copy` in names, but different PDF contents!
    fs::write(root.join("Policy_1039289157 (4).pdf"), vec![0x11u8; 20_100]).unwrap();
    fs::write(root.join("Policy_Copy.pdf"), vec![0x22u8; 20_200]).unwrap();
    fs::write(
        root.join("VehicleCare_Estimate_1.pdf"),
        vec![0x33u8; 15_000],
    )
    .unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(
        plan.duplicates_count, 0,
        "Different content must NEVER be deduped even if named _Copy or (4)"
    );
    assert_eq!(plan.organized_files_count, 3);
    assert_eq!(plan.categories[0].category, "Bills & Receipts");
}

#[test]
fn edge_05_exact_8kib_and_64kib_chunk_boundary_sizes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    for &sz in &[1usize, 4095, 4096, 8191, 8192, 8193, 65_536] {
        let mut a = vec![(sz % 251) as u8; sz];
        let mut b = a.clone();
        // True duplicate pair for `a`
        fs::write(root.join(format!("dup_{sz}.bin")), &a).unwrap();
        fs::write(root.join(format!("dup_{sz} (1).bin")), &a).unwrap();

        // Same-size non-duplicate differing at midpoint
        a[sz / 2] ^= 0xFF;
        b[sz / 2] ^= 0x0F;
        fs::write(root.join(format!("diffA_{sz}.bin")), &a).unwrap();
        fs::write(root.join(format!("diffB_{sz}.bin")), &b).unwrap();
    }

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(
        plan.duplicates_count, 7,
        "Exactly the 7 true duplicate pairs across all chunk boundaries must match"
    );
}

#[test]
fn edge_06_readonly_file_attribute_moves_and_restores_cleanly() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let p = root.join("readonly_tax_receipt.pdf");
    fs::write(&p, b"READONLY_TAX_PDF_DATA").unwrap();
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&p, perms).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.actions_applied, 1);

    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.operations_restored, 1);
    assert!(p.exists());

    // Clear readonly so TempDir cleanup succeeds on Windows
    let mut clear_perms = fs::metadata(&p).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    clear_perms.set_readonly(false);
    fs::set_permissions(&p, clear_perms).unwrap();
}

#[cfg(windows)]
#[test]
fn edge_07_locked_exclusive_file_on_windows_skips_gracefully_without_aborting_batch() {
    use std::os::windows::fs::OpenOptionsExt;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let locked_path = root.join("locked_bill.pdf");
    let free_path = root.join("free_college_notes.pdf");
    fs::write(&locked_path, b"LOCKED_IN_ADOBE_READER").unwrap();
    fs::write(&free_path, b"FREE_LECTURE_NOTES").unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(plan.actions.len(), 2);

    // Hold an exclusive Win32 handle (`share_mode(0)`) during Apply!
    let _exclusive_handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_path)
        .unwrap();

    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(rep.actions_applied, 1, "Unlocked file must still succeed");
    assert_eq!(rep.actions_skipped, 1, "Locked file must skip gracefully");
    assert!(!rep.warnings.is_empty());
    assert!(locked_path.exists());

    drop(_exclusive_handle);

    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.operations_restored, 1);
    assert!(free_path.exists());
}

#[test]
fn edge_08_idempotent_second_apply_is_clean_noop() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(root.join("electricity_bill.pdf"), b"BILL_CONTENT").unwrap();
    fs::write(root.join("sem4_notes.pdf"), b"NOTES_CONTENT").unwrap();

    let opts = ExecutionOptions {
        dry_run: false,
        ..Default::default()
    };

    let plan1 = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let rep1 = execute_plan(&plan1, &opts).unwrap();
    assert_eq!(rep1.actions_applied, 2);

    // Run a second time on the already-organized directory!
    let plan2 = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(
        plan2.actions.len(),
        0,
        "Second scan must be a 0-action no-op"
    );
    let rep2 = execute_plan(&plan2, &opts).unwrap();
    assert_eq!(rep2.actions_applied, 0);
}

#[test]
fn edge_09_multi_run_stacked_lifo_undo() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let opts = ExecutionOptions {
        dry_run: false,
        ..Default::default()
    };

    // Run 1
    let f1 = root.join("jan_invoice.pdf");
    fs::write(&f1, b"JAN_DATA").unwrap();
    let plan1 = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let rep1 = execute_plan(&plan1, &opts).unwrap();

    // Run 2 (new loose file arrives later)
    let f2 = root.join("feb_invoice.pdf");
    fs::write(&f2, b"FEB_DATA").unwrap();
    let plan2 = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let rep2 = execute_plan(&plan2, &opts).unwrap();

    assert_ne!(rep1.run_id, rep2.run_id);

    // Undo latest (Run 2), then Undo Run 1
    let u2 = undo_run(root, None).unwrap();
    assert_eq!(u2.run_id, rep2.run_id);
    assert!(f2.exists());
    assert!(!f1.exists());

    let u1 = undo_run(root, None).unwrap();
    assert_eq!(u1.run_id, rep1.run_id);
    assert!(f1.exists());
    assert!(f2.exists());
}

#[test]
fn edge_10_simulated_mid_run_power_loss_recovery() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let moved_src = root.join("moved_before_crash.pdf");
    let unmoved_src = root.join("pending_never_moved.pdf");
    fs::write(&moved_src, b"MOVED_PAYLOAD").unwrap();
    fs::write(&unmoved_src, b"UNMOVED_PAYLOAD").unwrap();
    let (h_moved, _) = hash_file_blake3(&moved_src).unwrap();

    let q_dir = Journal::quarantine_root_for(root)
        .join("runs")
        .join("crash-run-01");
    fs::create_dir_all(&q_dir).unwrap();
    let moved_dst = q_dir.join("00001__moved_before_crash.pdf");

    let journal = Journal::open_or_create(root).unwrap();
    let now = chrono::Utc::now();
    journal
        .insert_run(
            "crash-run-01",
            root,
            now,
            now + chrono::Duration::days(30),
            &q_dir,
        )
        .unwrap();

    // Op 1 completed before simulated power loss
    let op1 = journal
        .record_pending_op(
            "crash-run-01",
            1,
            "quarantine_duplicate",
            &moved_src,
            &moved_dst,
            13,
            Some(&h_moved),
        )
        .unwrap();
    fs::rename(&moved_src, &moved_dst).unwrap();
    journal.mark_op_applied(op1).unwrap();

    // Op 2 wrote write-ahead `pending` row, then power died before `fs::rename`!
    let _op2 = journal
        .record_pending_op(
            "crash-run-01",
            2,
            "quarantine_duplicate",
            &unmoved_src,
            &q_dir.join("00002__pending_never_moved.pdf"),
            15,
            None,
        )
        .unwrap();

    // Run status is still `'applying'`! `undo_run` must recover cleanly!
    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.run_id, "crash-run-01");
    assert_eq!(undo.operations_restored, 1);
    assert_eq!(undo.failed_operations, 0);
    assert!(moved_src.exists());
    assert!(unmoved_src.exists());
}

#[test]
fn edge_11_protected_os_and_drive_roots_rejected() {
    #[cfg(windows)]
    {
        let err = build_cleanup_plan(&ScanConfig::new(Path::new(r"C:\"))).unwrap_err();
        assert!(matches!(err, SafaaiError::ProtectedSystemRoot(_)));

        let err_win = build_cleanup_plan(&ScanConfig::new(Path::new(r"C:\Windows"))).unwrap_err();
        assert!(matches!(err_win, SafaaiError::ProtectedSystemRoot(_)));
    }

    #[cfg(unix)]
    {
        let err_root = build_cleanup_plan(&ScanConfig::new(Path::new("/"))).unwrap_err();
        assert!(matches!(err_root, SafaaiError::ProtectedSystemRoot(_)));

        if Path::new("/usr").exists() {
            let err_usr = build_cleanup_plan(&ScanConfig::new(Path::new("/usr"))).unwrap_err();
            assert!(matches!(err_usr, SafaaiError::ProtectedSystemRoot(_)));
        }
    }

    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let p = Path::new(&home);
        if p.exists() {
            let err_home = build_cleanup_plan(&ScanConfig::new(p)).unwrap_err();
            assert!(matches!(err_home, SafaaiError::ProtectedSystemRoot(_)));
        }
    }
}

#[test]
fn edge_12_user_created_file_in_category_folder_preserved_during_undo() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(root.join("gst_invoice.pdf"), b"INVOICE_1").unwrap();
    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();

    // User manually saves a new file inside `Bills & Receipts/` before running Undo
    let manual_file = root.join("Bills & Receipts").join("manual_keep.txt");
    fs::write(&manual_file, b"USER_MANUAL_NOTE").unwrap();

    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.operations_restored, 1);
    assert!(root.join("gst_invoice.pdf").exists());
    assert!(
        manual_file.exists(),
        "User's manual file inside category folder must NEVER be deleted during Undo"
    );
}

#[test]
fn edge_13_extracted_subfolder_apps_and_pyinstaller_bundles_protected() {
    use std::fs::FileTimes;
    use std::io::Write;
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let old = SystemTime::now() - Duration::from_secs(150 * 86_400);

    // Extracted PyInstaller utility folder (mirrors real `ASUS_Thermal_Tool_1.0.5\_internal\base_library.zip`)
    let pyinst_dir = root.join("ATT (1)").join("ASUS_Thermal_Tool_1.0.5");
    let internal_dir = pyinst_dir.join("_internal");
    fs::create_dir_all(&internal_dir).unwrap();

    for p in [
        pyinst_dir.join("ASUS_Thermal_Tool.exe"),
        internal_dir.join("base_library.zip"),
    ] {
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(b"EXTRACTED_UTILITY_FILE").unwrap();
        f.set_times(FileTimes::new().set_modified(old)).unwrap();
    }

    // Loose root installer (`depth == 1`) SHOULD still be flagged as a stale installer candidate
    let root_installer = root.join("Anaconda3-Old-Windows-x86_64.exe");
    {
        let mut f = fs::File::create(&root_installer).unwrap();
        f.write_all(b"ROOT_INSTALLER_PAYLOAD").unwrap();
        f.set_times(FileTimes::new().set_modified(old)).unwrap();
    }

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(
        plan.stale_installers_count, 1,
        "Only loose root installer should be flagged; extracted subfolder utility must stay untouched"
    );
    assert_eq!(
        plan.actions[0].source_path.file_name().unwrap(),
        "Anaconda3-Old-Windows-x86_64.exe"
    );
}

#[test]
fn edge_14_storage_memory_diff_is_exact_to_single_byte() {
    use safaai_core::seed_chaotic_downloads;

    let tmp = TempDir::new().unwrap();
    seed_chaotic_downloads(tmp.path()).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(tmp.path())).unwrap();
    let apply_rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();

    let delta = apply_rep
        .before_storage
        .active_bytes
        .checked_sub(apply_rep.after_storage.active_bytes)
        .expect("after_bytes <= before_bytes");

    assert_eq!(
        delta, apply_rep.bytes_cleaned,
        "Measured Before - After active folder bytes must equal bytes_cleaned to the exact byte"
    );
    assert_eq!(
        apply_rep.duplicate_bytes_cleaned + apply_rep.stale_installer_bytes_cleaned,
        apply_rep.bytes_cleaned
    );
    assert_eq!(
        apply_rep.after_storage.quarantine_bytes,
        apply_rep.bytes_cleaned
    );

    let undo_rep = undo_run(tmp.path(), None).unwrap();
    assert_eq!(
        undo_rep.after_storage.active_bytes, apply_rep.before_storage.active_bytes,
        "Undo must restore exact original byte count"
    );
    assert_eq!(undo_rep.after_storage.quarantine_bytes, 0);
}

#[test]
fn edge_15_five_engine_space_reclamation_and_bit_exact_undo() {
    use std::fs::{File, FileTimes};
    use std::io::Write;
    use std::time::{Duration, SystemTime};
    use zip::write::SimpleFileOptions;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. Compressible CSV (zero duplicates! Must shrink via Lossless Compaction & physically free space!)
    let mut csv_body = String::from("part_id,vehicle_model,price_inr,warehouse_city\n");
    for i in 0..3_500 {
        csv_body.push_str(&format!("PRT-{i:05},Maruti Swift VXI,4590.00,Gurugram\n"));
    }
    let csv_path = root.join("Cleaned_maruti_parts.csv");
    fs::write(&csv_path, csv_body.as_bytes()).unwrap();
    let (orig_csv_hash, orig_csv_len) = hash_file_blake3(&csv_path).unwrap();
    assert!(orig_csv_len > 120 * 1024);

    // 2. Extracted ZIP Twin (`bundle.zip` sitting right next to already-extracted `bundle/hello.txt`)
    let extracted_dir = root.join("bundle");
    fs::create_dir_all(&extracted_dir).unwrap();
    fs::write(extracted_dir.join("hello.txt"), vec![0x41u8; 8192]).unwrap();
    let zip_twin_path = root.join("bundle.zip");
    {
        let zf = File::create(&zip_twin_path).unwrap();
        let mut zw = zip::ZipWriter::new(zf);
        zw.start_file("hello.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&vec![0x41u8; 8192]).unwrap();
        zw.finish().unwrap();
    }

    // 3. Superseded Installer Version Chain (< 30 days old, DIFFERENT sizes!)
    let two_days_ago = SystemTime::now() - Duration::from_secs(2 * 86_400);
    {
        let mut old_ver = File::create(root.join("Antigravity-x64-1.1.exe")).unwrap();
        old_ver.write_all(&vec![0x99u8; 20_000]).unwrap();
        old_ver
            .set_times(FileTimes::new().set_modified(two_days_ago))
            .unwrap();
    }
    fs::write(root.join("Antigravity-x64-1.2.exe"), vec![0x88u8; 25_000]).unwrap();

    // 4. Nested project with rebuildable `node_modules/` cache (>= 256 KiB) + protected source code
    let app_dir = root.join("my-react-app");
    fs::create_dir_all(app_dir.join("src")).unwrap();
    fs::create_dir_all(app_dir.join("node_modules")).unwrap();
    fs::write(app_dir.join("package.json"), b"{\"name\":\"app\"}").unwrap();
    fs::write(
        app_dir.join("src").join("App.tsx"),
        b"export const App = () => null;",
    )
    .unwrap();
    fs::write(
        app_dir.join("node_modules").join("bundle_cache.js"),
        vec![0x77u8; 300 * 1024],
    )
    .unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert!(
        plan.compressed_files_count >= 1,
        "CSV must be flagged for lossless compaction"
    );
    assert_eq!(
        plan.extracted_archives_count, 1,
        "bundle.zip must be caught as extracted twin"
    );
    assert_eq!(
        plan.superseded_versions_count, 1,
        "Older Antigravity 1.1 must be caught"
    );
    assert_eq!(
        plan.rebuildable_caches_count, 1,
        "node_modules must be surfaced"
    );

    let rep = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert!(
        rep.compression_bytes_saved > 100 * 1024,
        "Expected >100 KiB real compression savings, got {}",
        rep.compression_bytes_saved
    );
    assert!(rep.physical_drive_bytes_freed >= rep.compression_bytes_saved);
    assert!(
        app_dir.join("src").join("App.tsx").exists(),
        "Project source code must stay 100% untouched"
    );
    assert!(!app_dir.join("node_modules").exists());

    // Now test 1-Click Undo: CSV must decompress back to exact original BLAKE3 hash!
    let undo = undo_run(root, None).unwrap();
    assert_eq!(undo.failed_operations, 0);
    assert!(undo.files_decompressed >= 1);
    assert!(csv_path.exists());
    let (restored_hash, restored_len) = hash_file_blake3(&csv_path).unwrap();
    assert_eq!(restored_hash, orig_csv_hash);
    assert_eq!(restored_len, orig_csv_len);
    assert!(app_dir
        .join("node_modules")
        .join("bundle_cache.js")
        .exists());
}

#[test]
fn edge_16_ten_cycles_never_increase_size_on_disk_and_legacy_bloat_purged() {
    use safaai_core::{capture_storage_snapshot, QUARANTINE_DIR_NAME};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Seed an incompressible-only ~639 KB folder (mirrors the user's exact 639 KB folder test!)
    let mut payload_a = vec![0u8; 320 * 1024];
    let mut payload_b = vec![0u8; 319 * 1024];
    blake3::Hasher::new()
        .update(b"INCOMPRESSIBLE_PDF_A")
        .finalize_xof()
        .fill(&mut payload_a);
    blake3::Hasher::new()
        .update(b"INCOMPRESSIBLE_PDF_B")
        .finalize_xof()
        .fill(&mut payload_b);

    fs::write(root.join("BRIO_INSURANCE.pdf"), &payload_a).unwrap();
    fs::write(root.join("final_verified.pdf"), &payload_b).unwrap();

    let clean_baseline = capture_storage_snapshot(root).active_on_disk_bytes;

    // Simulate leftover v0.1/v0.2 `.safaai_quarantine` WAL bloat (`639 KB -> 684 KB` bug!)
    let legacy_q = root.join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&legacy_q).unwrap();
    fs::write(legacy_q.join("journal.sqlite3"), vec![0xAAu8; 16 * 1024]).unwrap();
    fs::write(
        legacy_q.join("journal.sqlite3-wal"),
        vec![0xBBu8; 29 * 1024],
    )
    .unwrap();

    let bloated_before = capture_storage_snapshot(root);
    assert!(bloated_before.active_on_disk_bytes > clean_baseline);
    assert!(bloated_before.legacy_bloat_bytes >= 45 * 1024);

    // Run 5 full Apply + Undo cycles (10 operations!) and assert Size on disk NEVER exceeds baseline
    // and `.safaai_quarantine` NEVER exists inside `root`!
    for _ in 0..5 {
        let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
        let rep = execute_plan(
            &plan,
            &ExecutionOptions {
                dry_run: false,
                ..Default::default()
            },
        )
        .unwrap();

        assert!(
            !root.join(QUARANTINE_DIR_NAME).exists(),
            ".safaai_quarantine must NEVER exist inside the user's folder!"
        );
        assert!(
            rep.after_storage.active_on_disk_bytes <= clean_baseline,
            "Size on disk after Apply ({}) must NEVER exceed clean baseline ({})!",
            rep.after_storage.active_on_disk_bytes,
            clean_baseline
        );

        let u = undo_run(root, None).unwrap();
        assert_eq!(u.after_storage.active_on_disk_bytes, clean_baseline);
        assert!(!root.join(QUARANTINE_DIR_NAME).exists());
    }
}

#[test]
fn edge_17_local_content_peek_ai_classifies_opaque_pdf_docx_and_txt() {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use safaai_core::ActionKind;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. Opaque `10144.pdf` containing a zlib/FlateDecode compressed PDF electricity invoice stream
    let pdf_stream = b"BT /F1 12 Tf 72 720 Td (BSES Rajdhani Electricity Tax Invoice GSTIN 07AAACB1234F1Z5 Amount Payable Rupees 1840) Tj ET";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(pdf_stream).unwrap();
    let compressed = enc.finish().unwrap();

    let mut pdf_bytes = Vec::new();
    pdf_bytes.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
    pdf_bytes.extend_from_slice(&compressed);
    pdf_bytes.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    fs::write(root.join("10144.pdf"), &pdf_bytes).unwrap();

    // 2. Opaque `Document_009.docx` (real OOXML zip with `word/document.xml`)
    {
        let f = fs::File::create(root.join("Document_009.docx")).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("word/document.xml", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            b"<?xml version=\"1.0\"?><w:document><w:body><w:p><w:r><w:t>Operating Systems Semester 5 Lecture Syllabus University Exam Professor</w:t></w:r></w:p></w:body></w:document>",
        )
        .unwrap();
        zw.finish().unwrap();
    }

    // 3. Opaque `scan_8812.txt` containing a resume
    fs::write(
        root.join("scan_8812.txt"),
        b"Chitresh Bhatia - Curriculum Vitae\nSoftware Engineering Internship Experience & Technical Skills\n",
    )
    .unwrap();

    // 4. Generic `random_note_42.txt` with no domain keywords -> must fall back to `Documents` (0 false positives)
    fs::write(
        root.join("random_note_42.txt"),
        b"Remember to water the plants on Sunday afternoon.\n",
    )
    .unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    assert_eq!(plan.stats.content_ai_classified, 3);

    let find_cat = |fname: &str| -> String {
        let act = plan
            .actions
            .iter()
            .find(|a| a.source_path.file_name().unwrap().to_string_lossy() == fname)
            .unwrap_or_else(|| panic!("missing action for {fname}"));
        match &act.kind {
            ActionKind::OrganizeIntoGroup { category } => category.clone(),
            ActionKind::CompressLossless {
                category: Some(cat),
                ..
            } => cat.clone(),
            other => panic!("unexpected action kind for {fname}: {other:?}"),
        }
    };

    assert_eq!(find_cat("10144.pdf"), "Bills & Receipts");
    assert_eq!(find_cat("Document_009.docx"), "College Notes");
    assert_eq!(find_cat("scan_8812.txt"), "Internship & Career");
    assert_eq!(find_cat("random_note_42.txt"), "Documents");
}

#[test]
fn edge_18_benchmark_single_pass_telemetry_peak_rss_and_markdown_export() {
    use safaai_core::{benchmark_folder, seed_synthetic_workload};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let written = seed_synthetic_workload(root, 48).unwrap();
    assert!(written > 0);

    let report = benchmark_folder(&ScanConfig::new(root), 3).unwrap();
    assert_eq!(report.iterations, 3);
    assert_eq!(report.samples.len(), 3);
    assert_eq!(
        report.stage1_eliminated_files + report.stage1_size_candidates,
        report.eligible_files
    );
    assert!(report.duplicates_found >= 1);
    assert!(report.extracted_archives_found >= 1);
    assert!(report.superseded_versions_found >= 1);
    assert!(report.stale_installers_found >= 1);
    assert!(report.content_ai_classified >= 1);
    assert!(report.median_ms > 0.0);

    #[cfg(windows)]
    {
        assert!(
            report.peak_rss_bytes > 1024 * 1024,
            "Expected Win32 Peak RSS > 1 MiB, got {}",
            report.peak_rss_bytes
        );
    }

    let md = report.to_markdown_report();
    assert!(md.contains("Real-Life Read-Only Benchmark"));
    assert!(md.contains("Peak Process Memory (RSS)"));
    assert!(md.contains("5-Engine Breakdown"));
}

#[test]
fn edge_19_randomized_fuzz_trees_preserve_zero_data_loss_invariant() {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};
    use walkdir::WalkDir;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn tree_digest(root: &Path) -> BTreeMap<PathBuf, String> {
        let mut map = BTreeMap::new();
        for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
            if entry.file_type().is_file() {
                let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
                let (h, _) = hash_file_blake3(entry.path()).unwrap();
                map.insert(rel, h);
            }
        }
        map
    }

    // Deterministic SplitMix64 PRNG across 20 adversarial directory trees
    fn next_u64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    let stale_time = SystemTime::now() - Duration::from_secs(55 * 86_400);

    for seed in 1u64..=30 {
        let mut rng = seed.wrapping_mul(0xA5A5_5A5A_F0F0_0F0F);
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let file_count = 8 + (next_u64(&mut rng) % 10) as usize;
        let shared_dup = vec![(seed as u8).wrapping_mul(17); 10 * 1024];

        for idx in 0..file_count {
            let mode = next_u64(&mut rng) % 6;
            match mode {
                0 => {
                    let name = if idx % 2 == 0 {
                        format!("report_{seed}_{idx}.pdf")
                    } else {
                        format!("report_{seed} ({idx}).pdf")
                    };
                    fs::write(root.join(name), &shared_dup).unwrap();
                }
                1 => {
                    let p = root.join(format!("installer_{seed}_{idx}.msi"));
                    let mut f = fs::File::create(&p).unwrap();
                    let sz = 4096 + (next_u64(&mut rng) % 8192) as usize;
                    let mut buf = vec![0u8; sz];
                    blake3::Hasher::new()
                        .update(&rng.to_le_bytes())
                        .finalize_xof()
                        .fill(&mut buf);
                    f.write_all(&buf).unwrap();
                    f.set_times(fs::FileTimes::new().set_modified(stale_time))
                        .unwrap();
                }
                2 => {
                    let csv = format!("row,metric,seed\n{idx},99.5,{seed}\n").repeat(3200);
                    fs::write(root.join(format!("metrics_invoice_{idx}.csv")), csv).unwrap();
                }
                3 => {
                    let folder_name = format!("bundle_{seed}_{idx}");
                    let sub = root.join(&folder_name);
                    fs::create_dir_all(&sub).unwrap();
                    fs::write(sub.join("notes.txt"), b"already extracted payload").unwrap();

                    let zf = fs::File::create(root.join(format!("{folder_name}.zip"))).unwrap();
                    let mut zw = ZipWriter::new(zf);
                    zw.start_file(
                        format!("{folder_name}/notes.txt"),
                        SimpleFileOptions::default(),
                    )
                    .unwrap();
                    zw.write_all(b"already extracted payload").unwrap();
                    zw.finish().unwrap();
                }
                4 => {
                    fs::write(
                        root.join(format!("990{idx}.txt")),
                        b"University Semester 6 Lecture Syllabus Assignment Professor Exam\n",
                    )
                    .unwrap();
                }
                _ => {
                    let sub = root.join("personal_keep");
                    fs::create_dir_all(&sub).unwrap();
                    fs::write(
                        sub.join(format!("keep_{idx}.dat")),
                        format!("KEEP_{seed}_{idx}"),
                    )
                    .unwrap();
                }
            }
        }

        let before = tree_digest(root);
        let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
        let apply_rep = execute_plan(
            &plan,
            &ExecutionOptions {
                dry_run: false,
                ..Default::default()
            },
        )
        .unwrap();

        if apply_rep.actions_applied > 0 {
            let undo_rep = undo_run(root, None).unwrap();
            assert_eq!(
                undo_rep.failed_operations, 0,
                "Undo had failed ops on fuzz seed {seed}"
            );
        }

        let after_undo = tree_digest(root);
        assert_eq!(
            before, after_undo,
            "Zero-data-loss invariant violated on fuzz seed {seed}!"
        );
    }
}
