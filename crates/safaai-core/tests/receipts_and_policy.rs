//! Cleanup Receipts (sealed, exportable, verifiable) and IT policy enforcement.

use std::fs;
use std::path::Path;

use safaai_core::{
    build_cleanup_plan_with_policy, build_receipt, execute_plan_with_policy, render_markdown,
    undo_run_with_policy, verify_receipt_json, ActionKind, EffectivePolicy, ExecutionOptions,
    Integrity, Journal, Policy, QuarantineStrategy, ReceiptCheck, SafaaiError, ScanConfig,
};
use tempfile::TempDir;

fn noise(seed: &str, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    blake3::Hasher::new()
        .update(seed.as_bytes())
        .finalize_xof()
        .fill(&mut v);
    v
}

/// Two duplicate pairs plus a loose document, so plans contain quarantine and organize actions.
fn seed(root: &Path) {
    let a = noise("a", 6000);
    let b = noise("b", 9000);
    fs::write(root.join("report.pdf"), &a).unwrap();
    fs::write(root.join("report (1).pdf"), &a).unwrap();
    fs::write(root.join("photo.jpg"), &b).unwrap();
    fs::write(root.join("photo (1).jpg"), &b).unwrap();
    fs::write(root.join("invoice_march.pdf"), noise("inv", 3000)).unwrap();
}

fn layer(p: Policy) -> EffectivePolicy {
    EffectivePolicy::from_layers(vec![("test-policy.toml".into(), p)])
}

fn apply_opts() -> ExecutionOptions {
    ExecutionOptions {
        dry_run: false,
        ..Default::default()
    }
}

#[test]
fn rp_01_runs_are_sealed_and_receipts_verify() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    seed(root);
    let none = EffectivePolicy::none();

    let plan = build_cleanup_plan_with_policy(&ScanConfig::new(root), &none).unwrap();
    let rep = execute_plan_with_policy(&plan, &apply_opts(), &none).unwrap();
    assert!(rep.actions_applied > 0);

    let receipt = build_receipt(root, Some(&rep.run_id)).unwrap();
    assert_eq!(receipt.integrity, Integrity::Verified);
    assert_eq!(
        receipt.sealed_root.as_deref(),
        Some(receipt.receipt_root.as_str())
    );
    assert!(receipt.operations.iter().filter(|o| o.applied).count() >= rep.actions_applied);
    assert!(render_markdown(&receipt).contains(&receipt.receipt_root));

    // Exported JSON is self-verifying...
    let json = serde_json::to_string_pretty(&receipt).unwrap();
    assert!(matches!(
        verify_receipt_json(&json).unwrap(),
        ReceiptCheck::Valid { .. }
    ));
    // ...and any edit to an operation is detected.
    let mut forged = receipt.clone();
    forged.operations[0].destination = "C:\\elsewhere\\x.pdf".into();
    let forged_json = serde_json::to_string(&forged).unwrap();
    assert!(matches!(
        verify_receipt_json(&forged_json).unwrap(),
        ReceiptCheck::Tampered { .. }
    ));

    // Undo changes statuses but not what was sealed: still verified.
    undo_run_with_policy(root, Some(&rep.run_id), &none).unwrap();
    let after_undo = build_receipt(root, Some(&rep.run_id)).unwrap();
    assert_eq!(after_undo.integrity, Integrity::Verified);
    assert!(after_undo.operations.iter().any(|o| o.status == "undone"));
}

#[test]
fn rp_02_journal_edits_after_sealing_are_detected() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    seed(root);
    let none = EffectivePolicy::none();
    let plan = build_cleanup_plan_with_policy(&ScanConfig::new(root), &none).unwrap();
    let rep = execute_plan_with_policy(&plan, &apply_opts(), &none).unwrap();

    let db = Journal::journal_db_path(&safaai_core::safety::validate_target_root(root).unwrap());
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute(
        "UPDATE operations SET file_size = file_size + 1 WHERE run_id = ?1",
        rusqlite::params![rep.run_id],
    )
    .unwrap();
    drop(conn);

    let receipt = build_receipt(root, Some(&rep.run_id)).unwrap();
    assert_eq!(receipt.integrity, Integrity::Modified);
}

#[test]
fn rp_03_policy_allowed_and_denied_roots() {
    let tmp = TempDir::new().unwrap();
    let allowed = tmp.path().join("Downloads");
    let other = tmp.path().join("Projects");
    let legal = allowed.join("Legal");
    for d in [&allowed, &other, &legal] {
        fs::create_dir_all(d).unwrap();
        seed(d);
    }

    let pol = layer(Policy {
        allowed_roots: vec![allowed.to_string_lossy().into_owned()],
        denied_roots: vec![legal.to_string_lossy().into_owned()],
        ..Default::default()
    });

    assert!(build_cleanup_plan_with_policy(&ScanConfig::new(&allowed), &pol).is_ok());
    assert!(matches!(
        build_cleanup_plan_with_policy(&ScanConfig::new(&other), &pol),
        Err(SafaaiError::PolicyDenied(_))
    ));
    assert!(matches!(
        build_cleanup_plan_with_policy(&ScanConfig::new(&legal), &pol),
        Err(SafaaiError::PolicyDenied(_))
    ));

    // A plan built elsewhere cannot be executed against a forbidden folder either.
    let plan =
        build_cleanup_plan_with_policy(&ScanConfig::new(&other), &EffectivePolicy::none()).unwrap();
    assert!(matches!(
        execute_plan_with_policy(&plan, &apply_opts(), &pol),
        Err(SafaaiError::PolicyDenied(_))
    ));
}

#[test]
fn rp_04_policy_filters_actions_and_caps_runs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    seed(root);

    let free =
        build_cleanup_plan_with_policy(&ScanConfig::new(root), &EffectivePolicy::none()).unwrap();
    assert!(free
        .actions
        .iter()
        .any(|a| matches!(a.kind, ActionKind::OrganizeIntoGroup { .. })));

    let no_org = layer(Policy {
        allow_organize: Some(false),
        allow_compression: Some(false),
        ..Default::default()
    });
    let plan = build_cleanup_plan_with_policy(&ScanConfig::new(root), &no_org).unwrap();
    assert!(plan.actions.iter().all(|a| matches!(
        a.kind,
        ActionKind::QuarantineDuplicate { .. }
            | ActionKind::QuarantineExtractedArchive { .. }
            | ActionKind::QuarantineSupersededVersion { .. }
            | ActionKind::QuarantineStaleInstaller { .. }
    )));
    assert_eq!(plan.organized_files_count, 0);
    assert_eq!(plan.compression_bytes_reclaimable, 0);

    // Even an unfiltered plan is filtered again at execution time.
    let rep = execute_plan_with_policy(&free, &apply_opts(), &no_org).unwrap();
    assert_eq!(rep.files_organized, 0);

    let capped = layer(Policy {
        max_actions_per_run: Some(1),
        ..Default::default()
    });
    assert!(matches!(
        build_cleanup_plan_with_policy(&ScanConfig::new(root), &capped),
        Err(SafaaiError::PolicyDenied(_))
    ));
}

#[test]
fn rp_05_policy_tightens_options_and_writes_audit_receipts() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("work");
    let audit = tmp.path().join("audit");
    fs::create_dir_all(&root).unwrap();
    seed(&root);

    let pol = layer(Policy {
        allow_free_space: Some(false),
        min_retention_days: Some(90),
        require_hash_verification: Some(true),
        audit_dir: Some(audit.to_string_lossy().into_owned()),
        ..Default::default()
    });

    let plan = build_cleanup_plan_with_policy(&ScanConfig::new(&root), &pol).unwrap();
    let rep = execute_plan_with_policy(
        &plan,
        &ExecutionOptions {
            dry_run: false,
            retention_days: 1,
            quarantine_strategy: QuarantineStrategy::OsRecycleBin,
            ..Default::default()
        },
        &pol,
    )
    .unwrap();
    assert!(!rep.recycled_directly, "free-space mode must be downgraded");
    let expires = rep.expires_at.expect("quarantined");
    assert!(expires - chrono::Utc::now() > chrono::Duration::days(89));

    let undo = undo_run_with_policy(&root, Some(&rep.run_id), &pol).unwrap();
    assert!(undo.operations_restored > 0);

    let files: Vec<_> = fs::read_dir(&audit)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        files
            .iter()
            .any(|f| f.contains("-apply-") && f.ends_with(".json")),
        "{files:?}"
    );
    assert!(
        files
            .iter()
            .any(|f| f.contains("-undo-") && f.ends_with(".json")),
        "{files:?}"
    );
    for f in &files {
        let text = fs::read_to_string(audit.join(f)).unwrap();
        assert!(matches!(
            verify_receipt_json(&text).unwrap(),
            ReceiptCheck::Valid { .. }
        ));
    }
}
