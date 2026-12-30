//! Regression tests for the critical findings of the v0.3.0 security review:
//!   C1 — untrusted / planted undo journals could move files to arbitrary paths.
//!   C2 — protected-path checks were exact-match only and bypassable through junctions / symlinks.
//!   C3 — quarantine vaults inherited permissive drive-root ACLs and tampered copies were restored silently.

use std::fs;
use std::path::{Path, PathBuf};

use safaai_core::safety::{ensure_private_dir, is_protected_system_root};
use safaai_core::{
    build_cleanup_plan, execute_plan, hash_file_blake3, purge_expired_quarantine, undo_run,
    ActionKind, ExecutionOptions, Journal, SafaaiError, ScanConfig, QUARANTINE_DIR_NAME,
};
use tempfile::TempDir;

fn apply_opts() -> ExecutionOptions {
    ExecutionOptions {
        dry_run: false,
        ..Default::default()
    }
}

/// Writes a journal row set claiming `payload` (inside `quarantine_dir`) was moved from `claimed_source`.
fn forge_run(
    journal: &Journal,
    run_id: &str,
    root: &Path,
    quarantine_dir: &Path,
    claimed_source: &Path,
    payload: &Path,
) {
    let now = chrono::Utc::now();
    journal
        .insert_run(
            run_id,
            root,
            now - chrono::Duration::days(60),
            now - chrono::Duration::days(30),
            quarantine_dir,
        )
        .unwrap();
    let size = fs::metadata(payload).unwrap().len();
    let op = journal
        .record_pending_op(
            run_id,
            1,
            "quarantine_duplicate",
            claimed_source,
            payload,
            size,
            None,
        )
        .unwrap();
    journal.mark_op_applied(op).unwrap();
    journal.finalize_run(run_id, "applied", size, 1).unwrap();
}

#[test]
fn sec_01_planted_in_folder_legacy_journal_is_never_trusted() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("downloads");
    let victim_dir = tmp.path().join("startup");
    fs::create_dir_all(root.join(QUARANTINE_DIR_NAME)).unwrap();
    fs::create_dir_all(&victim_dir).unwrap();

    let payload = root.join("invoice.pdf");
    fs::write(&payload, b"@echo PAYLOAD\n").unwrap();
    let victim = victim_dir.join("evil.cmd");

    // Exactly what an attacker could ship inside a zip extracted into Downloads.
    let conn =
        rusqlite::Connection::open(root.join(QUARANTINE_DIR_NAME).join("journal.sqlite3")).unwrap();
    conn.execute_batch(
        "CREATE TABLE runs (run_id TEXT PRIMARY KEY, target_root TEXT NOT NULL, created_at TEXT NOT NULL,
           expires_at TEXT NOT NULL, status TEXT NOT NULL, bytes_cleaned INTEGER NOT NULL DEFAULT 0,
           files_affected INTEGER NOT NULL DEFAULT 0, quarantine_dir TEXT NOT NULL);
         CREATE TABLE operations (op_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
           seq INTEGER NOT NULL, action_kind TEXT NOT NULL, source_path TEXT NOT NULL, dest_path TEXT NOT NULL,
           file_size INTEGER NOT NULL, blake3_hash TEXT, status TEXT NOT NULL, error_msg TEXT,
           applied_at TEXT, undone_at TEXT);
         CREATE TABLE created_dirs (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
           dir_path TEXT NOT NULL);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runs VALUES ('planted-run', ?1, '2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z',
           'applied', 1, 1, ?2)",
        rusqlite::params![root.to_string_lossy(), tmp.path().to_string_lossy()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO operations (run_id, seq, action_kind, source_path, dest_path, file_size, status)
         VALUES ('planted-run', 1, 'quarantine_duplicate', ?1, ?2, 14, 'applied')",
        rusqlite::params![victim.to_string_lossy(), payload.to_string_lossy()],
    )
    .unwrap();
    drop(conn);

    let err = undo_run(&root, None).unwrap_err();
    assert!(
        matches!(err, SafaaiError::JournalNotFound(_)),
        "planted in-folder journal must be ignored, got {err:?}"
    );
    assert!(!victim.exists(), "undo must never write outside the target");
    assert!(payload.exists());
}

#[test]
fn sec_02_tampered_external_journal_cannot_restore_outside_target() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("downloads");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let q_dir = Journal::quarantine_root_for(&root)
        .join("runs")
        .join("forged-run-01");
    fs::create_dir_all(&q_dir).unwrap();

    let payload_abs = q_dir.join("00001__evil.cmd");
    fs::write(&payload_abs, b"@echo PAYLOAD\n").unwrap();
    let payload_dotdot = q_dir.join("00002__evil.cmd");
    fs::write(&payload_dotdot, b"@echo PAYLOAD\n").unwrap();

    let journal = Journal::open_or_create(&root).unwrap();
    forge_run(
        &journal,
        "forged-run-01",
        &root,
        &q_dir,
        &outside.join("abs.cmd"),
        &payload_abs,
    );
    // Second op: lexically "inside" the root but escaping via `..`
    let op2 = journal
        .record_pending_op(
            "forged-run-01",
            2,
            "quarantine_duplicate",
            &root.join("..").join("outside").join("dotdot.cmd"),
            &payload_dotdot,
            14,
            None,
        )
        .unwrap();
    journal.mark_op_applied(op2).unwrap();
    drop(journal);

    let report = undo_run(&root, None).unwrap();
    assert_eq!(report.operations_restored, 0);
    assert_eq!(report.failed_operations, 2, "{:?}", report.warnings);
    assert!(!outside.join("abs.cmd").exists());
    assert!(!outside.join("dotdot.cmd").exists());
    assert!(payload_abs.exists() && payload_dotdot.exists());
}

#[test]
fn sec_03_untrusted_quarantine_location_refused_by_undo_and_purge() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("downloads");
    fs::create_dir_all(&root).unwrap();

    // A folder of precious user data dressed up to look like a quarantine run directory.
    let precious = tmp.path().join("Documents").join("runs").join("evil-run");
    fs::create_dir_all(&precious).unwrap();
    let precious_file = precious.join("thesis.docx");
    fs::write(&precious_file, b"irreplaceable").unwrap();

    let journal = Journal::open_or_create(&root).unwrap();
    forge_run(
        &journal,
        "evil-run",
        &root,
        &precious,
        &root.join("thesis.docx"),
        &precious_file,
    );
    drop(journal);

    let err = undo_run(&root, None).unwrap_err();
    assert!(matches!(err, SafaaiError::UntrustedJournal(_)), "{err:?}");

    let purge = purge_expired_quarantine(&root, Some(0), false).unwrap();
    assert_eq!(purge.runs_purged, 0);
    assert!(!purge.warnings.is_empty());
    assert!(
        precious_file.exists(),
        "purge must never trash untrusted folders"
    );
}

#[test]
fn sec_04_protected_trees_match_by_prefix_not_exact_name() {
    let refused = [
        r"C:\Windows\Web",
        r"C:\Windows\System32\drivers",
        r"C:\Program Files\Git",
        r"C:\Program Files\Git\usr\bin",
        r"D:\Program Files (x86)\Steam",
        r"C:\ProgramData\Microsoft",
        r"D:\$Recycle.Bin\S-1-5-21",
        r"E:\System Volume Information\x",
        r"E:\.safaai_quarantine_vault\runs",
        r"C:\Users\Default\Downloads",
        r"C:\Users\Public",
        "/usr/local/bin",
        "/etc/ssh",
        "/var/lib/docker",
        "/opt/google",
        "/System/Library",
        "/private/etc",
        "/home",
        "/tmp",
    ];
    for p in refused {
        assert!(
            is_protected_system_root(Path::new(p)),
            "'{p}' must be refused"
        );
    }

    let allowed = [
        r"C:\Users\alice\Downloads",
        r"D:\Data\Reports",
        r"E:\Projects\old-builds",
        "/home/alice/Downloads",
        "/Users/alice/Desktop",
        "/var/folders/ab/xyz/T/extract",
        "/tmp/extract-123",
        "/mnt/usb/photos",
    ];
    for p in allowed {
        assert!(
            !is_protected_system_root(Path::new(p)),
            "'{p}' must stay cleanable"
        );
    }

    // Per-user application data is refused, but temp folders beneath it stay cleanable.
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let home = PathBuf::from(home);
        assert!(is_protected_system_root(
            &home.join("AppData").join("Roaming").join("Code")
        ));
        assert!(is_protected_system_root(
            &home.join("Library").join("Preferences")
        ));
    }
    let tmp = TempDir::new().unwrap();
    assert!(!is_protected_system_root(tmp.path()));
}

#[cfg(windows)]
fn make_dir_link(link: &Path, target: &Path) {
    let out = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("run mklink");
    assert!(out.status.success(), "mklink /J failed: {out:?}");
}

#[cfg(unix)]
fn make_dir_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

/// Removes only the link itself, never the target's contents.
fn remove_dir_link(link: &Path) {
    #[cfg(windows)]
    let _ = fs::remove_dir(link);
    #[cfg(unix)]
    let _ = fs::remove_file(link);
}

#[test]
fn sec_05_junction_or_symlink_cannot_bypass_protection() {
    let tmp = TempDir::new().unwrap();

    // (a) A link as the target root itself is refused outright.
    let real = tmp.path().join("real");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("a.txt"), b"a").unwrap();
    let link = tmp.path().join("link");
    make_dir_link(&link, &real);
    let err = build_cleanup_plan(&ScanConfig::new(&link)).unwrap_err();
    remove_dir_link(&link);
    assert!(matches!(err, SafaaiError::SymlinkRoot(_)), "{err:?}");

    // (b) A subfolder reached THROUGH a link into an OS tree is refused via its real path.
    #[cfg(windows)]
    let (os_tree, child) = (
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
        "Web",
    );
    #[cfg(unix)]
    let (os_tree, child) = ("/usr".to_string(), "share");

    if Path::new(&os_tree).join(child).is_dir() {
        let sys_link = tmp.path().join("innocent");
        make_dir_link(&sys_link, Path::new(&os_tree));
        let err = build_cleanup_plan(&ScanConfig::new(sys_link.join(child))).unwrap_err();
        remove_dir_link(&sys_link);
        assert!(
            matches!(err, SafaaiError::ProtectedSystemRoot(_)),
            "{err:?}"
        );
    }
}

#[test]
fn sec_06_tampered_quarantined_copy_is_not_restored() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let body = vec![0x5Au8; 4096];
    fs::write(root.join("report.pdf"), &body).unwrap();
    fs::write(root.join("report (1).pdf"), &body).unwrap();

    let plan = build_cleanup_plan(&ScanConfig::new(root)).unwrap();
    let dup = plan
        .actions
        .iter()
        .find(|a| matches!(a.kind, ActionKind::QuarantineDuplicate { .. }))
        .expect("duplicate planned")
        .source_path
        .clone();

    let rep = execute_plan(&plan, &apply_opts()).unwrap();
    let q_dir = rep.quarantine_dir.clone().expect("quarantine dir");
    let stored = fs::read_dir(&q_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_file())
        .expect("quarantined copy");

    // Same length, different bytes: only the BLAKE3 check can catch this.
    let mut tampered = body.clone();
    tampered[100] ^= 0xFF;
    fs::write(&stored, &tampered).unwrap();

    let undo = undo_run(root, None).unwrap();
    assert!(undo.failed_operations >= 1, "{:?}", undo.warnings);
    assert!(!dup.exists(), "tampered copy must not be restored");
    assert!(
        stored.exists(),
        "tampered copy stays in quarantine for review"
    );
    let (h, _) = hash_file_blake3(&stored).unwrap();
    assert_ne!(h, blake3::hash(&body).to_hex().to_string());
}

#[test]
fn sec_07_vault_directories_are_private_to_the_current_user() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join(".safaai_quarantine_vault");
    ensure_private_dir(&vault).unwrap();
    fs::create_dir_all(vault.join("runs").join("r1")).unwrap();
    fs::write(vault.join("runs").join("r1").join("f.bin"), b"secret").unwrap();
    // Idempotent on an existing vault (re-locks previously exposed vaults).
    ensure_private_dir(&vault).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&vault).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(windows)]
    {
        let broad = ["Everyone", "Authenticated Users", "BUILTIN\\Users"];
        let acl_of = |p: &Path| {
            let out = std::process::Command::new("icacls")
                .arg(p)
                .output()
                .expect("run icacls");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let vault_acl = acl_of(&vault);
        assert!(
            !vault_acl.contains("(I)"),
            "vault DACL must not inherit: {vault_acl}"
        );
        let file_acl = acl_of(&vault.join("runs").join("r1").join("f.bin"));
        for who in broad {
            assert!(!vault_acl.contains(who), "vault grants {who}: {vault_acl}");
            assert!(
                !file_acl.contains(who),
                "vault file grants {who}: {file_acl}"
            );
        }
    }

    // A pre-planted link (e.g. in shared /tmp or a drive root) must never be adopted as a vault.
    let elsewhere = tmp.path().join("attacker_owned");
    fs::create_dir_all(&elsewhere).unwrap();
    let planted = tmp.path().join(".safaai_vault");
    make_dir_link(&planted, &elsewhere);
    let adopted = ensure_private_dir(&planted);
    remove_dir_link(&planted);
    assert!(adopted.is_err(), "linked vault must be refused");
}
