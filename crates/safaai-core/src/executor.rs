use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::{Duration as ChronoDuration, Utc};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::compressor::{
    apply_transparent_ntfs_compression, compress_file_verified_zip, decompress_verified_zip,
    query_file_size_on_disk, query_volume_profile, remove_transparent_ntfs_compression,
};
use crate::error::{Result, SafaaiError};
use crate::hasher::hash_file_blake3;
use crate::journal::{Journal, StoredOperation};
use crate::models::{
    ActionKind, ApplyReport, CleanupPlan, ExecutionOptions, PurgeReport, QuarantineStrategy,
    StorageSnapshot, UndoReport, CROSS_DRIVE_VAULT_NAME, QUARANTINE_DIR_NAME,
};
use crate::policy::EffectivePolicy;
use crate::safety::{
    disambiguate_destination, ensure_private_dir, is_reparse_or_symlink, path_is_within, path_key,
    resolves_within, validate_target_root,
};

const LOW_DISK_SPACE_THRESHOLD: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
#[cfg(windows)]
const MIN_EVACUATION_DRIVE_FREE: u64 = 15 * 1024 * 1024 * 1024; // 15 GiB

/// Applies (or previews) a plan. Enforces this machine's IT policy (`policy.toml`), if installed:
/// forbidden folders/actions are refused, options are tightened, and audit receipts are written.
pub fn execute_plan(plan: &CleanupPlan, options: &ExecutionOptions) -> Result<ApplyReport> {
    execute_plan_with_policy(plan, options, &EffectivePolicy::system()?)
}

/// Like [`execute_plan`] with an explicit policy (tests, tooling).
pub fn execute_plan_with_policy(
    plan: &CleanupPlan,
    options: &ExecutionOptions,
    policy: &EffectivePolicy,
) -> Result<ApplyReport> {
    policy.check_root(&plan.target_root)?;
    let opts = policy.adjust_options(options);
    let mut report = if policy.is_managed() {
        let mut governed = plan.clone();
        policy.filter_plan(&mut governed)?;
        execute_plan_unpoliced(&governed, &opts)?
    } else {
        execute_plan_unpoliced(plan, &opts)?
    };
    if !opts.dry_run && report.actions_applied > 0 {
        write_audit_receipts(
            policy,
            &report.target_root,
            &report.run_id,
            "apply",
            &mut report.warnings,
        );
    }
    Ok(report)
}

/// Copies the run's Cleanup Receipt into every policy `audit_dir` (best effort; failures become warnings).
fn write_audit_receipts(
    policy: &EffectivePolicy,
    target_root: &Path,
    run_id: &str,
    event: &str,
    warnings: &mut Vec<String>,
) {
    let dirs = policy.audit_dirs();
    if dirs.is_empty() {
        return;
    }
    let mut receipt = match crate::receipt::build_receipt(target_root, Some(run_id)) {
        Ok(r) => r,
        Err(e) => {
            warnings.push(format!("Could not build the audit receipt: {e}"));
            return;
        }
    };
    let env_first = |keys: &[&str]| keys.iter().find_map(|k| std::env::var(k).ok());
    receipt.machine = env_first(&["COMPUTERNAME", "HOSTNAME"]);
    receipt.user = env_first(&["USERNAME", "USER"]);
    let machine: String = receipt
        .machine
        .as_deref()
        .unwrap_or("machine")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let Ok(body) = serde_json::to_vec_pretty(&receipt) else {
        return;
    };
    for dir in dirs {
        let name = format!("{machine}-{run_id}-{event}-{stamp}.json");
        let tmp = dir.join(format!(".{name}.part"));
        let result = fs::create_dir_all(&dir)
            .and_then(|_| fs::write(&tmp, &body))
            .and_then(|_| fs::rename(&tmp, dir.join(&name)));
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            warnings.push(format!(
                "Could not write the audit receipt to '{}': {e}",
                dir.display()
            ));
        }
    }
}

fn execute_plan_unpoliced(plan: &CleanupPlan, options: &ExecutionOptions) -> Result<ApplyReport> {
    let target_root = validate_target_root(&plan.target_root)?;
    let vol_profile = query_volume_profile(&target_root);
    let before_storage = capture_storage_snapshot(&target_root);

    let candidate_evac_drive = if options.quarantine_strategy == QuarantineStrategy::SmartAuto {
        if before_storage
            .drive_free_bytes
            .map(|f| f < LOW_DISK_SPACE_THRESHOLD)
            .unwrap_or(false)
        {
            find_spacious_secondary_drive(&target_root)
        } else {
            None
        }
    } else {
        None
    };

    let use_os_recycle = options.quarantine_strategy == QuarantineStrategy::OsRecycleBin;

    if options.dry_run || plan.actions.is_empty() {
        // Even on an empty plan, if `dry_run == false` and legacy `.safaai_quarantine` bloat exists, purge it!
        if !options.dry_run && before_storage.legacy_bloat_bytes > 0 {
            Journal::cleanup_legacy_in_folder_bloat(&target_root);
        }

        let after_snap = if !options.dry_run && before_storage.legacy_bloat_bytes > 0 {
            capture_storage_snapshot(&target_root)
        } else {
            let reclaim = plan.total_bytes_reclaimable;
            let q_bytes_planned = plan.duplicate_bytes_reclaimable
                + plan.extracted_archive_bytes_reclaimable
                + plan.superseded_version_bytes_reclaimable
                + plan.stale_installer_bytes_reclaimable
                + plan.rebuildable_cache_bytes_reclaimable;

            let q_files_planned = plan.duplicates_count
                + plan.extracted_archives_count
                + plan.superseded_versions_count
                + plan.stale_installers_count
                + plan.rebuildable_caches_count;

            // The OS Recycle Bin / Trash lives on the SAME volume, so recycling frees nothing until it is emptied.
            let physical_freed = if candidate_evac_drive.is_some() {
                reclaim + before_storage.legacy_bloat_bytes
            } else {
                plan.compression_bytes_reclaimable + before_storage.legacy_bloat_bytes
            };

            StorageSnapshot {
                // Note: Transparent NTFS compression reduces `active_on_disk_bytes` while keeping logical `active_bytes` intact!
                active_bytes: before_storage.active_bytes.saturating_sub(q_bytes_planned),
                active_on_disk_bytes: before_storage
                    .active_on_disk_bytes
                    .saturating_sub(reclaim + before_storage.legacy_bloat_bytes),
                active_files: before_storage.active_files.saturating_sub(q_files_planned),
                quarantine_bytes: if candidate_evac_drive.is_some() || use_os_recycle {
                    0
                } else {
                    before_storage
                        .quarantine_bytes
                        .saturating_add(q_bytes_planned)
                },
                quarantine_files: if candidate_evac_drive.is_some() || use_os_recycle {
                    0
                } else {
                    before_storage.quarantine_files + q_files_planned
                },
                legacy_bloat_bytes: 0,
                drive_free_bytes: before_storage
                    .drive_free_bytes
                    .map(|f| f.saturating_add(physical_freed)),
                drive_total_bytes: before_storage.drive_total_bytes,
            }
        };

        let physical_freed = if candidate_evac_drive.is_some() {
            plan.total_bytes_reclaimable + before_storage.legacy_bloat_bytes
        } else {
            plan.compression_bytes_reclaimable + before_storage.legacy_bloat_bytes
        };

        return Ok(ApplyReport {
            run_id: if options.dry_run {
                "dry-run-preview".to_string()
            } else {
                "noop-clean".to_string()
            },
            dry_run: options.dry_run,
            target_root,
            quarantine_dir: None,
            evacuated_to_drive: candidate_evac_drive,
            recycled_directly: use_os_recycle,
            expires_at: None,
            actions_planned: plan.actions.len(),
            actions_applied: 0,
            actions_skipped: 0,
            bytes_cleaned: plan.total_bytes_reclaimable + before_storage.legacy_bloat_bytes,
            physical_drive_bytes_freed: physical_freed,
            duplicate_bytes_cleaned: plan.duplicate_bytes_reclaimable,
            extracted_archive_bytes_cleaned: plan.extracted_archive_bytes_reclaimable,
            superseded_bytes_cleaned: plan.superseded_version_bytes_reclaimable,
            stale_installer_bytes_cleaned: plan.stale_installer_bytes_reclaimable,
            cache_bytes_cleaned: plan.rebuildable_cache_bytes_reclaimable,
            compression_bytes_saved: plan.compression_bytes_reclaimable,
            files_organized: plan.organized_files_count,
            files_compressed: plan.compressed_files_count,
            duplicates_quarantined: plan.duplicates_count,
            extracted_archives_quarantined: plan.extracted_archives_count,
            superseded_quarantined: plan.superseded_versions_count,
            stale_installers_quarantined: plan.stale_installers_count,
            caches_cleaned: plan.rebuildable_caches_count,
            before_storage,
            after_storage: after_snap,
            warnings: if use_os_recycle && plan.total_bytes_reclaimable > 0 {
                vec![recycle_bin_notice(
                    plan.total_bytes_reclaimable
                        .saturating_sub(plan.compression_bytes_reclaimable),
                )]
            } else {
                Vec::new()
            },
        });
    }

    let now = Utc::now();
    let expires_at = now + ChronoDuration::days(options.retention_days as i64);
    let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
    let run_id = format!("{}-{}", now.format("%Y%m%d-%H%M%S"), short_uuid);

    // Opens external journal (in `%LOCALAPPDATA%\Safaai\journals\...`) & removes any legacy in-folder `.safaai_quarantine` bloat!
    let journal = Journal::open_or_create(&target_root)?;

    let (quarantine_run_dir, actual_evac_drive) = if let Some(evac_drive) = candidate_evac_drive {
        let vault_top = evac_drive.join(CROSS_DRIVE_VAULT_NAME);
        let try_dir = vault_top.join("runs").join(&run_id);
        // Drive roots grant `Authenticated Users: Modify` by default: only evacuate into a vault that is
        // verified to be a real directory locked down to the current user, otherwise stay on-drive.
        if ensure_private_dir(&vault_top).is_ok() && fs::create_dir_all(&try_dir).is_ok() {
            (try_dir, Some(evac_drive))
        } else {
            let ext_q = Journal::quarantine_root_for(&target_root)
                .join("runs")
                .join(&run_id);
            fs::create_dir_all(&ext_q)?;
            (ext_q, None)
        }
    } else {
        let ext_q = Journal::quarantine_root_for(&target_root)
            .join("runs")
            .join(&run_id);
        if !use_os_recycle {
            fs::create_dir_all(&ext_q)?;
        }
        (ext_q, None)
    };
    let candidate_evac_drive = actual_evac_drive;

    journal.insert_run(&run_id, &target_root, now, expires_at, &quarantine_run_dir)?;

    let mut reserved_dests = HashSet::new();
    let mut actions_applied = 0usize;
    let mut actions_skipped = 0usize;
    // Legacy in-folder bloat only counts as reclaimed if `open_or_create` actually removed it
    // (it is deliberately kept while old quarantined files still live inside it).
    let legacy_reclaimed = if target_root.join(QUARANTINE_DIR_NAME).exists() {
        0
    } else {
        before_storage.legacy_bloat_bytes
    };
    let mut bytes_cleaned = legacy_reclaimed;
    let mut physical_drive_bytes_freed = legacy_reclaimed;
    let mut recycled_bytes = 0u64;
    let mut keeper_checks: HashMap<PathBuf, bool> = HashMap::new();
    let mut duplicate_bytes_cleaned = 0u64;
    let mut extracted_archive_bytes_cleaned = 0u64;
    let mut superseded_bytes_cleaned = 0u64;
    let mut stale_installer_bytes_cleaned = 0u64;
    let mut cache_bytes_cleaned = 0u64;
    let mut compression_bytes_saved = 0u64;
    let mut files_organized = 0usize;
    let mut files_compressed = 0usize;
    let mut duplicates_quarantined = 0usize;
    let mut extracted_archives_quarantined = 0usize;
    let mut superseded_quarantined = 0usize;
    let mut stale_installers_quarantined = 0usize;
    let mut caches_cleaned = 0usize;
    let mut warnings = Vec::new();

    for action in &plan.actions {
        // Defense in depth: never act on a path outside the validated target folder, whatever the plan says.
        let dest_in_root = action.kind.is_quarantine()
            || matches!(action.kind, ActionKind::CleanRebuildableCache { .. })
            || path_is_within(&action.proposed_dest_path, &target_root);
        if !path_is_within(&action.source_path, &target_root)
            || !resolves_within(&action.source_path, &target_root)
            || !dest_in_root
        {
            actions_skipped += 1;
            warnings.push(format!(
                "Refused '{}': planned paths fall outside the target folder",
                action.source_path.display()
            ));
            continue;
        }

        if let ActionKind::CleanRebuildableCache { .. } = &action.kind {
            if !action.source_path.is_dir() {
                actions_skipped += 1;
                continue;
            }
            let dir_name = action
                .source_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("cache");

            if use_os_recycle || candidate_evac_drive.is_some() {
                // Directories cannot be streamed across drives, so in evacuation mode caches go to the
                // Recycle Bin too — journaled, so `undo` can put them back.
                match recycle_journaled(&journal, &run_id, action, None)? {
                    Ok(()) => {
                        actions_applied += 1;
                        caches_cleaned += 1;
                        cache_bytes_cleaned += action.file_size;
                        bytes_cleaned += action.file_size;
                        recycled_bytes += action.file_size;
                    }
                    Err(e) => {
                        actions_skipped += 1;
                        warnings.push(format!(
                            "Could not recycle cache '{}': {e}",
                            action.source_path.display()
                        ));
                    }
                }
            } else {
                let desired = quarantine_run_dir.join(format!("{:05}__{dir_name}", action.seq));
                let actual_dest = disambiguate_destination(&desired, &mut reserved_dests);
                let op_id = journal.record_pending_op(
                    &run_id,
                    action.seq,
                    action.kind.label(),
                    &action.source_path,
                    &actual_dest,
                    action.file_size,
                    None,
                )?;
                match fs::rename(&action.source_path, &actual_dest) {
                    Ok(()) => {
                        journal.mark_op_applied(op_id)?;
                        actions_applied += 1;
                        caches_cleaned += 1;
                        cache_bytes_cleaned += action.file_size;
                        bytes_cleaned += action.file_size;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        journal.mark_op_failed(op_id, &msg)?;
                        actions_skipped += 1;
                        warnings.push(format!(
                            "Could not quarantine cache '{}' ({msg})",
                            action.source_path.display()
                        ));
                    }
                }
            }
            continue;
        }

        let meta = match fs::symlink_metadata(&action.source_path) {
            Ok(m) => m,
            Err(e) => {
                actions_skipped += 1;
                warnings.push(format!(
                    "Skipped '{}': no longer accessible ({e})",
                    action.source_path.display()
                ));
                continue;
            }
        };

        if is_reparse_or_symlink(&meta) || !meta.is_file() {
            actions_skipped += 1;
            continue;
        }

        let current_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        if meta.len() != action.file_size || current_mtime != action.modified_unix_secs {
            actions_skipped += 1;
            warnings.push(format!(
                "Skipped '{}': file changed after scan completed",
                action.source_path.display()
            ));
            continue;
        }

        // Handle Lossless File Compaction:
        //   - On NTFS: Transparent Kernel WOF LZX / LZNT1 compression (keeps exact filename!)
        //   - On ExFAT/FAT/Unix: Verified `.zip` compaction when cluster-aligned Size on disk shrinks!
        if let ActionKind::CompressLossless {
            category,
            transparent_ntfs,
            ..
        } = &action.kind
        {
            if *transparent_ntfs {
                let needs_move =
                    category.is_some() && action.proposed_dest_path != action.source_path;
                let final_path = if needs_move {
                    if let Some(parent) = action.proposed_dest_path.parent() {
                        if let Err(e) =
                            ensure_dir_tracking_created(parent, &target_root, &run_id, &journal)
                        {
                            actions_skipped += 1;
                            warnings.push(format!("Could not create '{}': {e}", parent.display()));
                            continue;
                        }
                    }
                    disambiguate_destination(&action.proposed_dest_path, &mut reserved_dests)
                } else {
                    action.source_path.clone()
                };

                let op_label = if needs_move {
                    "move_and_compress_ntfs"
                } else {
                    "compress_ntfs_in_place"
                };

                let op_id = journal.record_pending_op(
                    &run_id,
                    action.seq,
                    op_label,
                    &action.source_path,
                    &final_path,
                    action.file_size,
                    None,
                )?;

                if needs_move {
                    if let Err(e) = fs::rename(&action.source_path, &final_path) {
                        journal.mark_op_failed(op_id, &e.to_string())?;
                        actions_skipped += 1;
                        warnings.push(format!(
                            "Could not move '{}': {e}",
                            action.source_path.display()
                        ));
                        continue;
                    }
                }

                match apply_transparent_ntfs_compression(
                    &final_path,
                    action.file_size,
                    vol_profile.cluster_size,
                ) {
                    Ok((before_disk, after_disk)) => {
                        journal.mark_op_applied_with_details(op_id, op_label, &final_path, None)?;
                        let saved = before_disk.saturating_sub(after_disk);
                        actions_applied += 1;
                        files_compressed += 1;
                        if needs_move {
                            files_organized += 1;
                        }
                        compression_bytes_saved += saved;
                        bytes_cleaned += saved;
                        physical_drive_bytes_freed += saved;
                    }
                    Err(_) => {
                        // File didn't shrink on disk: keep normal organized move if moved!
                        if needs_move {
                            journal.mark_op_applied_with_details(
                                op_id,
                                "organize_into_group",
                                &final_path,
                                None,
                            )?;
                            actions_applied += 1;
                            files_organized += 1;
                        } else {
                            journal.mark_op_failed(op_id, "No cluster reduction")?;
                            actions_skipped += 1;
                        }
                    }
                }
                continue;
            }

            // ExFAT / non-NTFS `.zip` compaction path
            if let Some(parent) = action.proposed_dest_path.parent() {
                if let Err(e) = ensure_dir_tracking_created(parent, &target_root, &run_id, &journal)
                {
                    actions_skipped += 1;
                    warnings.push(format!("Could not create '{}': {e}", parent.display()));
                    continue;
                }
            }
            let actual_zip_dest =
                disambiguate_destination(&action.proposed_dest_path, &mut reserved_dests);

            let op_id = journal.record_pending_op(
                &run_id,
                action.seq,
                "compress_lossless",
                &action.source_path,
                &actual_zip_dest,
                action.file_size,
                None,
            )?;

            match compress_file_verified_zip(
                &action.source_path,
                &actual_zip_dest,
                vol_profile.cluster_size,
            ) {
                Ok((orig_blake3, before_disk, after_disk)) => {
                    if let Err(e) = fs::remove_file(&action.source_path) {
                        let _ = fs::remove_file(&actual_zip_dest);
                        journal.mark_op_failed(op_id, &e.to_string())?;
                        actions_skipped += 1;
                        continue;
                    }

                    journal.mark_op_applied_with_details(
                        op_id,
                        "compress_lossless",
                        &actual_zip_dest,
                        Some(&orig_blake3),
                    )?;

                    let saved = before_disk.saturating_sub(after_disk);
                    actions_applied += 1;
                    files_compressed += 1;
                    if category.is_some() {
                        files_organized += 1;
                    }
                    compression_bytes_saved += saved;
                    bytes_cleaned += saved;
                    physical_drive_bytes_freed += saved;
                }
                Err(_) => {
                    if let Some(cat) = category {
                        let fname = action
                            .source_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file");
                        let fallback_dest = disambiguate_destination(
                            &target_root.join(cat).join(fname),
                            &mut reserved_dests,
                        );
                        match fs::rename(&action.source_path, &fallback_dest) {
                            Ok(()) => {
                                journal.mark_op_applied_with_details(
                                    op_id,
                                    "organize_into_group",
                                    &fallback_dest,
                                    None,
                                )?;
                                actions_applied += 1;
                                files_organized += 1;
                            }
                            Err(e) => {
                                journal.mark_op_failed(op_id, &e.to_string())?;
                                actions_skipped += 1;
                            }
                        }
                    } else {
                        journal.mark_op_failed(op_id, "No cluster reduction")?;
                        actions_skipped += 1;
                    }
                }
            }
            continue;
        }

        let mut recorded_hash = action.blake3_hash.clone();
        if options.verify_hashes_before_move {
            match hash_file_blake3(&action.source_path) {
                Ok((live_hash, live_size)) if live_size == action.file_size => {
                    if let Some(expected) = &action.blake3_hash {
                        if expected != &live_hash {
                            actions_skipped += 1;
                            warnings.push(format!(
                                "Skipped '{}': contents changed since the scan (BLAKE3 mismatch)",
                                action.source_path.display()
                            ));
                            continue;
                        }
                    }
                    recorded_hash = Some(live_hash);
                }
                Ok(_) => {
                    actions_skipped += 1;
                    warnings.push(format!(
                        "Skipped '{}': size changed since the scan",
                        action.source_path.display()
                    ));
                    continue;
                }
                Err(e) => {
                    actions_skipped += 1;
                    warnings.push(format!(
                        "Skipped '{}': could not re-hash before moving ({e})",
                        action.source_path.display()
                    ));
                    continue;
                }
            }
        }

        // A duplicate may only leave if the copy we keep is still there, unchanged, and byte-identical.
        if let ActionKind::QuarantineDuplicate { keeper_path } = &action.kind {
            let ok = *keeper_checks.entry(keeper_path.clone()).or_insert_with(|| {
                keeper_still_matches(keeper_path, action.file_size, action.blake3_hash.as_deref())
            });
            if !ok {
                actions_skipped += 1;
                warnings.push(format!(
                    "Kept '{}': its surviving copy '{}' is missing or changed since the scan",
                    action.source_path.display(),
                    keeper_path.display()
                ));
                continue;
            }
        }

        if action.kind.is_quarantine() && use_os_recycle {
            match recycle_journaled(&journal, &run_id, action, recorded_hash.as_deref())? {
                Ok(()) => {
                    actions_applied += 1;
                    bytes_cleaned += action.file_size;
                    recycled_bytes += action.file_size;
                    account_quarantine_kind(
                        &action.kind,
                        action.file_size,
                        &mut duplicates_quarantined,
                        &mut duplicate_bytes_cleaned,
                        &mut extracted_archives_quarantined,
                        &mut extracted_archive_bytes_cleaned,
                        &mut superseded_quarantined,
                        &mut superseded_bytes_cleaned,
                        &mut stale_installers_quarantined,
                        &mut stale_installer_bytes_cleaned,
                    );
                }
                Err(e) => {
                    actions_skipped += 1;
                    warnings.push(format!(
                        "Could not move '{}' to OS Recycle Bin: {e}",
                        action.source_path.display()
                    ));
                }
            }
            continue;
        }

        let file_name = action
            .source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");

        let actual_dest = if action.kind.is_quarantine() {
            let desired = quarantine_run_dir.join(format!("{:05}__{file_name}", action.seq));
            disambiguate_destination(&desired, &mut reserved_dests)
        } else {
            if let Some(parent) = action.proposed_dest_path.parent() {
                if let Err(e) = ensure_dir_tracking_created(parent, &target_root, &run_id, &journal)
                {
                    actions_skipped += 1;
                    warnings.push(format!("Could not create '{}': {e}", parent.display()));
                    continue;
                }
            }
            disambiguate_destination(&action.proposed_dest_path, &mut reserved_dests)
        };

        let op_id = journal.record_pending_op(
            &run_id,
            action.seq,
            action.kind.label(),
            &action.source_path,
            &actual_dest,
            action.file_size,
            recorded_hash.as_deref(),
        )?;

        match move_file_same_or_cross_drive(&action.source_path, &actual_dest) {
            Ok(()) => {
                journal.mark_op_applied(op_id)?;
                actions_applied += 1;
                if action.kind.is_quarantine() {
                    bytes_cleaned += action.file_size;
                    if candidate_evac_drive.is_some() {
                        physical_drive_bytes_freed += action.file_size;
                    }
                    account_quarantine_kind(
                        &action.kind,
                        action.file_size,
                        &mut duplicates_quarantined,
                        &mut duplicate_bytes_cleaned,
                        &mut extracted_archives_quarantined,
                        &mut extracted_archive_bytes_cleaned,
                        &mut superseded_quarantined,
                        &mut superseded_bytes_cleaned,
                        &mut stale_installers_quarantined,
                        &mut stale_installer_bytes_cleaned,
                    );
                } else {
                    files_organized += 1;
                }
            }
            Err(e) => {
                let msg = e.to_string();
                journal.mark_op_failed(op_id, &msg)?;
                actions_skipped += 1;
                warnings.push(format!(
                    "Could not move '{}' ({msg})",
                    action.source_path.display()
                ));
            }
        }
    }

    if recycled_bytes > 0 {
        warnings.push(recycle_bin_notice(recycled_bytes));
    }

    let final_status = if actions_applied > 0 {
        "applied"
    } else {
        let _ = fs::remove_dir(&quarantine_run_dir);
        "empty"
    };
    journal.finalize_run(&run_id, final_status, bytes_cleaned, actions_applied)?;
    save_last_root_hint(&target_root);

    let after_storage = capture_storage_snapshot(&target_root);

    Ok(ApplyReport {
        run_id,
        dry_run: false,
        target_root,
        quarantine_dir: (!use_os_recycle).then_some(quarantine_run_dir),
        evacuated_to_drive: candidate_evac_drive,
        recycled_directly: use_os_recycle,
        expires_at: (!use_os_recycle).then_some(expires_at),
        actions_planned: plan.actions.len(),
        actions_applied,
        actions_skipped,
        bytes_cleaned,
        physical_drive_bytes_freed,
        duplicate_bytes_cleaned,
        extracted_archive_bytes_cleaned,
        superseded_bytes_cleaned,
        stale_installer_bytes_cleaned,
        cache_bytes_cleaned,
        compression_bytes_saved,
        files_organized,
        files_compressed,
        duplicates_quarantined,
        extracted_archives_quarantined,
        superseded_quarantined,
        stale_installers_quarantined,
        caches_cleaned,
        before_storage,
        after_storage,
        warnings,
    })
}

/// Journal action kind for items sent to the OS Recycle Bin / Trash. `dest_path` stores the original
/// path (the OS owns the real location); Undo restores it through the platform trash API.
const RECYCLE_KIND: &str = "recycle_os_trash";

fn recycle_bin_notice(bytes: u64) -> String {
    format!(
        "{} went to the OS Recycle Bin / Trash, which lives on the same drive: that space is only freed once \
         the Recycle Bin is emptied. Until then `safaai undo` can put everything back.",
        crate::models::format_bytes(bytes)
    )
}

/// Write-ahead journals a Recycle Bin move so Undo can find and restore the item later.
/// Outer `Result` = journal failure (abort run); inner = this item could not be recycled.
fn recycle_journaled(
    journal: &Journal,
    run_id: &str,
    action: &crate::models::PlannedAction,
    blake3_hash: Option<&str>,
) -> Result<std::result::Result<(), String>> {
    let op_id = journal.record_pending_op(
        run_id,
        action.seq,
        RECYCLE_KIND,
        &action.source_path,
        &action.source_path,
        action.file_size,
        blake3_hash,
    )?;
    match trash::delete(&action.source_path) {
        Ok(()) => {
            journal.mark_op_applied(op_id)?;
            Ok(Ok(()))
        }
        Err(e) => {
            let msg = e.to_string();
            journal.mark_op_failed(op_id, &msg)?;
            Ok(Err(msg))
        }
    }
}

/// The surviving copy of a duplicate group must still exist as a regular file with the same size
/// and (when known) the same BLAKE3 digest before any of its duplicates are removed.
fn keeper_still_matches(keeper: &Path, size: u64, expected_hash: Option<&str>) -> bool {
    let Ok(meta) = fs::symlink_metadata(keeper) else {
        return false;
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() != size {
        return false;
    }
    match expected_hash {
        Some(expected) => hash_file_blake3(keeper)
            .map(|(h, len)| len == size && h == expected)
            .unwrap_or(false),
        None => true,
    }
}

/// Restores the most recent Recycle Bin item whose original path is `original` and that was deleted
/// at or after `since_unix` (the run's start), so unrelated older items are never touched.
#[cfg(any(
    windows,
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    )
))]
fn restore_from_os_trash(original: &Path, since_unix: i64) -> std::result::Result<(), String> {
    use trash::os_limited::{list, restore_all};

    if fs::symlink_metadata(original).is_ok() {
        return Err(format!(
            "'{}' already exists again; restore the older copy manually from the Recycle Bin",
            original.display()
        ));
    }
    // Compare real paths: the journal may hold an 8.3 short path (`C:\Users\JOHNDO~1\...`) while the
    // Recycle Bin records the long form, so canonicalize the (existing) parent folder on both sides.
    let real_key = |p: &Path| -> Option<String> {
        let parent = p.parent()?;
        let real_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        Some(path_key(
            &crate::safety::strip_verbatim(&real_parent).join(p.file_name()?),
        ))
    };
    let want = real_key(original).ok_or("invalid original path")?;
    let mut candidates: Vec<_> = list()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|item| {
            item.time_deleted >= since_unix - 5
                && real_key(&item.original_path()).as_deref() == Some(want.as_str())
        })
        .collect();
    candidates.sort_by_key(|item| std::cmp::Reverse(item.time_deleted));
    candidates.truncate(1);
    if candidates.is_empty() {
        return Err("not found in the Recycle Bin / Trash (it may have been emptied)".to_string());
    }
    restore_all(candidates).map_err(|e| e.to_string())
}

#[cfg(not(any(
    windows,
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    )
)))]
fn restore_from_os_trash(original: &Path, _since_unix: i64) -> std::result::Result<(), String> {
    Err(format!(
        "this OS does not allow programmatic Trash restore; use Finder > Put Back for '{}'",
        original.display()
    ))
}

#[allow(clippy::too_many_arguments)]
fn account_quarantine_kind(
    kind: &ActionKind,
    size: u64,
    dup_c: &mut usize,
    dup_b: &mut u64,
    ext_c: &mut usize,
    ext_b: &mut u64,
    sup_c: &mut usize,
    sup_b: &mut u64,
    stl_c: &mut usize,
    stl_b: &mut u64,
) {
    match kind {
        ActionKind::QuarantineDuplicate { .. } => {
            *dup_c += 1;
            *dup_b += size;
        }
        ActionKind::QuarantineExtractedArchive { .. } => {
            *ext_c += 1;
            *ext_b += size;
        }
        ActionKind::QuarantineSupersededVersion { .. } => {
            *sup_c += 1;
            *sup_b += size;
        }
        ActionKind::QuarantineStaleInstaller { .. } => {
            *stl_c += 1;
            *stl_b += size;
        }
        _ => {}
    }
}

/// Restores a run. Enforces this machine's IT policy and writes an audit receipt when configured.
pub fn undo_run(target_root: &Path, requested_run_id: Option<&str>) -> Result<UndoReport> {
    undo_run_with_policy(target_root, requested_run_id, &EffectivePolicy::system()?)
}

/// Like [`undo_run`] with an explicit policy (tests, tooling).
pub fn undo_run_with_policy(
    target_root: &Path,
    requested_run_id: Option<&str>,
    policy: &EffectivePolicy,
) -> Result<UndoReport> {
    policy.check_root(target_root)?;
    let mut report = undo_run_unpoliced(target_root, requested_run_id)?;
    if report.operations_restored > 0 {
        write_audit_receipts(
            policy,
            &report.target_root,
            &report.run_id,
            "undo",
            &mut report.warnings,
        );
    }
    Ok(report)
}

fn undo_run_unpoliced(target_root: &Path, requested_run_id: Option<&str>) -> Result<UndoReport> {
    let abs_root = validate_target_root(target_root)?;
    let before_storage = capture_storage_snapshot(&abs_root);
    let journal = Journal::open_existing(&abs_root)?;
    let run = journal.resolve_run_for_undo(requested_run_id)?;

    // SECURITY: the journal is data, not authority. Only replay runs that belong to this folder and
    // whose quarantine lives where Safaai itself would have put it.
    if path_key(&run.target_root) != path_key(&abs_root) {
        return Err(SafaaiError::UntrustedJournal(format!(
            "run '{}' belongs to '{}', not '{}'",
            run.run_id,
            run.target_root.display(),
            abs_root.display()
        )));
    }
    if !Journal::is_trusted_quarantine_dir(&run.quarantine_dir, &run.run_id, &abs_root) {
        return Err(SafaaiError::UntrustedJournal(format!(
            "run '{}' points at unexpected quarantine location '{}'",
            run.run_id,
            run.quarantine_dir.display()
        )));
    }

    let ops = journal.get_applied_operations_reverse(&run.run_id)?;

    let mut reserved_restores = HashSet::new();
    let mut operations_restored = 0usize;
    let mut files_decompressed = 0usize;
    let mut collision_renames = 0usize;
    let mut failed_operations = 0usize;
    let mut bytes_restored = 0u64;
    let mut warnings = Vec::new();

    let short_run = run.run_id.chars().take(8).collect::<String>();

    for op in ops {
        if op.action_kind == RECYCLE_KIND {
            let inside = path_key(&op.source_path) != path_key(&abs_root)
                && path_is_within(&op.source_path, &abs_root)
                && resolves_within(&op.source_path, &abs_root);
            if !inside {
                failed_operations += 1;
                warnings.push(format!(
                    "Refused journal entry #{} ({RECYCLE_KIND}): '{}' is outside the target folder",
                    op.op_id,
                    op.source_path.display()
                ));
                continue;
            }
            if let Some(parent) = op.source_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match restore_from_os_trash(&op.source_path, run.created_at.timestamp()) {
                Ok(()) => {
                    journal.mark_op_undone(op.op_id)?;
                    operations_restored += 1;
                    bytes_restored += op.file_size;
                }
                Err(why) => {
                    failed_operations += 1;
                    warnings.push(format!(
                        "Could not restore '{}' from the Recycle Bin: {why}",
                        op.source_path.display()
                    ));
                }
            }
            continue;
        }

        if !op.dest_path.exists() {
            failed_operations += 1;
            warnings.push(format!(
                "Missing file at '{}' — could not restore '{}'",
                op.dest_path.display(),
                op.source_path.display()
            ));
            continue;
        }

        if let Err(why) = check_undo_op_paths(&op, &abs_root, &run.quarantine_dir) {
            failed_operations += 1;
            warnings.push(format!(
                "Refused journal entry #{} ({}): {why}",
                op.op_id, op.action_kind
            ));
            continue;
        }

        if op.action_kind != "compress_lossless" && op.action_kind != "compress_ntfs_in_place" {
            if let Err(why) = verify_stored_copy(&op) {
                failed_operations += 1;
                warnings.push(format!(
                    "Left '{}' in place, not restored: {why}",
                    op.dest_path.display()
                ));
                continue;
            }
        }

        if op.action_kind == "compress_ntfs_in_place" {
            match remove_transparent_ntfs_compression(&op.dest_path) {
                Ok(()) => {
                    journal.mark_op_undone(op.op_id)?;
                    operations_restored += 1;
                    files_decompressed += 1;
                    bytes_restored += op.file_size;
                }
                Err(e) => {
                    // The file is intact and readable either way; only its on-disk compression remains.
                    failed_operations += 1;
                    warnings.push(format!(
                        "Could not remove NTFS compression from '{}' ({e}); the file is intact",
                        op.dest_path.display()
                    ));
                }
            }
            continue;
        }

        if let Some(parent) = op.source_path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                failed_operations += 1;
                warnings.push(format!(
                    "Could not recreate original parent '{}' ({e})",
                    parent.display()
                ));
                continue;
            }
        }

        let restore_path = if op.source_path.exists() {
            collision_renames += 1;
            let fallback = build_restored_fallback_path(&op.source_path, &short_run);
            let safe_fallback = disambiguate_destination(&fallback, &mut reserved_restores);
            warnings.push(format!(
                "Original path '{}' already has a new file; restored safely as '{}'",
                op.source_path.display(),
                safe_fallback.display()
            ));
            safe_fallback
        } else {
            op.source_path.clone()
        };

        if op.action_kind == "move_and_compress_ntfs" {
            let _ = remove_transparent_ntfs_compression(&op.dest_path);
            match move_file_same_or_cross_drive(&op.dest_path, &restore_path) {
                Ok(()) => {
                    journal.mark_op_undone(op.op_id)?;
                    operations_restored += 1;
                    files_decompressed += 1;
                    bytes_restored += op.file_size;
                }
                Err(e) => {
                    failed_operations += 1;
                    warnings.push(format!(
                        "Failed restoring '{}': {e}",
                        op.dest_path.display()
                    ));
                }
            }
            continue;
        }

        if op.action_kind == "compress_lossless" {
            match decompress_verified_zip(&op.dest_path, &restore_path, op.blake3_hash.as_deref()) {
                Ok(written) => {
                    journal.mark_op_undone(op.op_id)?;
                    operations_restored += 1;
                    files_decompressed += 1;
                    bytes_restored += written;
                }
                Err(e) => {
                    failed_operations += 1;
                    warnings.push(format!(
                        "Failed decompressing '{}' -> '{}' ({e})",
                        op.dest_path.display(),
                        restore_path.display()
                    ));
                }
            }
            continue;
        }

        match move_file_same_or_cross_drive(&op.dest_path, &restore_path) {
            Ok(()) => {
                journal.mark_op_undone(op.op_id)?;
                operations_restored += 1;
                bytes_restored += op.file_size;
            }
            Err(e) => {
                failed_operations += 1;
                warnings.push(format!(
                    "Failed restoring '{}' -> '{}' ({e})",
                    op.dest_path.display(),
                    restore_path.display()
                ));
            }
        }
    }

    let _ = fs::remove_dir(&run.quarantine_dir);

    for created_dir in journal.get_created_dirs_reverse(&run.run_id)? {
        if path_key(&created_dir) != path_key(&abs_root)
            && path_is_within(&created_dir, &abs_root)
            && resolves_within(&created_dir, &abs_root)
        {
            let _ = fs::remove_dir(&created_dir);
        }
    }

    let remaining = journal.count_remaining_applied_ops(&run.run_id)?;
    let new_status = if remaining == 0 {
        "undone"
    } else {
        "partially_undone"
    };
    journal.update_run_status(&run.run_id, new_status)?;

    // If undo restored a legacy in-folder run, also remove any empty `.safaai_quarantine` left behind!
    Journal::cleanup_legacy_in_folder_bloat(&abs_root);

    let after_storage = capture_storage_snapshot(&abs_root);

    Ok(UndoReport {
        run_id: run.run_id,
        target_root: abs_root,
        operations_restored,
        files_decompressed,
        collision_renames,
        failed_operations,
        bytes_restored,
        before_storage,
        after_storage,
        warnings,
    })
}

/// Rejects journal rows whose paths escape the target folder or the run's quarantine directory,
/// either lexically (`..`, foreign absolute paths) or physically (junction / symlink redirects).
fn check_undo_op_paths(
    op: &StoredOperation,
    root: &Path,
    quarantine_dir: &Path,
) -> std::result::Result<(), String> {
    let source_ok = path_key(&op.source_path) != path_key(root)
        && path_is_within(&op.source_path, root)
        && resolves_within(&op.source_path, root);
    if !source_ok {
        return Err(format!(
            "original path '{}' is outside the target folder",
            op.source_path.display()
        ));
    }

    let dest_in_quarantine = path_is_within(&op.dest_path, quarantine_dir)
        && resolves_within(&op.dest_path, quarantine_dir);
    let dest_in_root = path_is_within(&op.dest_path, root) && resolves_within(&op.dest_path, root);

    let must_be_quarantined =
        op.action_kind.starts_with("quarantine_") || op.action_kind == "clean_rebuildable_cache";
    let dest_ok = if must_be_quarantined {
        dest_in_quarantine
    } else {
        dest_in_quarantine || dest_in_root
    };
    if !dest_ok {
        return Err(format!(
            "stored copy '{}' is outside the run's quarantine / target folder",
            op.dest_path.display()
        ));
    }
    Ok(())
}

/// Confirms a quarantined / moved file still has its original size and (when recorded) BLAKE3 digest,
/// so a copy tampered with while in quarantine is never silently "restored".
fn verify_stored_copy(op: &StoredOperation) -> std::result::Result<(), String> {
    let meta = fs::symlink_metadata(&op.dest_path).map_err(|e| e.to_string())?;
    if is_reparse_or_symlink(&meta) {
        return Err("stored copy was replaced by a symlink / junction".to_string());
    }
    if !meta.is_file() {
        return Ok(()); // rebuildable cache directories: nothing to hash
    }
    if meta.len() != op.file_size {
        return Err(format!(
            "size changed while stored ({} -> {} bytes)",
            op.file_size,
            meta.len()
        ));
    }
    if let Some(expected) = op.blake3_hash.as_deref() {
        let (actual, _) = hash_file_blake3(&op.dest_path).map_err(|e| e.to_string())?;
        if actual != expected {
            return Err("BLAKE3 digest no longer matches the original".to_string());
        }
    }
    Ok(())
}

fn move_file_same_or_cross_drive(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }

    if !src.is_file() {
        return Err(io::Error::other(
            "Cross-drive move is only supported for regular files",
        ));
    }

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    let tmp_dst = dst.with_extension("safaai_xdev_part");
    let mut in_f = File::open(src)?;
    let mut out_f = File::create(&tmp_dst)?;
    let mut src_hasher = blake3::Hasher::new();
    let mut copied = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        let n = in_f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        src_hasher.update(&buf[..n]);
        out_f.write_all(&buf[..n])?;
        copied += n as u64;
    }
    out_f.flush()?;
    // Durability: the copy must be on stable storage before the source is unlinked, or a power cut
    // between the two steps could lose the only copy.
    out_f.sync_all()?;
    drop(out_f);
    drop(in_f);

    let orig_hex = src_hasher.finalize().to_hex().to_string();
    let (dst_hex, dst_len) = hash_file_blake3(&tmp_dst)?;
    if dst_len != copied || dst_hex != orig_hex {
        let _ = fs::remove_file(&tmp_dst);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Cross-drive BLAKE3 verification failed; source untouched",
        ));
    }

    fs::rename(&tmp_dst, dst)?;
    fs::remove_file(src)?;
    Ok(())
}

pub fn purge_expired_quarantine(
    target_root: &Path,
    override_older_than_days: Option<u64>,
    dry_run: bool,
) -> Result<PurgeReport> {
    let policy = EffectivePolicy::system()?;
    policy.check_root(target_root)?;
    // Policy minimum retention also bounds a manual `--older-than` override.
    let override_older_than_days = match (override_older_than_days, policy.min_retention_days()) {
        (Some(days), Some(min)) => Some(days.max(min)),
        (other, _) => other,
    };
    let abs_root = validate_target_root(target_root)?;
    let journal = match Journal::open_existing(&abs_root) {
        Ok(j) => j,
        Err(_) => {
            return Ok(PurgeReport {
                dry_run,
                runs_purged: 0,
                files_sent_to_os_trash: 0,
                bytes_purged: 0,
                warnings: Vec::new(),
            })
        }
    };

    let now = Utc::now();
    let runs = journal.list_runs()?;

    let mut runs_purged = 0usize;
    let mut files_sent_to_os_trash = 0usize;
    let mut bytes_purged = 0u64;
    let mut warnings = Vec::new();

    for run in runs {
        if run.status != "applied" {
            continue;
        }

        // SECURITY: never send a folder to the OS Trash just because a journal row names it.
        if path_key(&run.target_root) != path_key(&abs_root)
            || !Journal::is_trusted_quarantine_dir(&run.quarantine_dir, &run.run_id, &abs_root)
        {
            warnings.push(format!(
                "Skipped run '{}': untrusted quarantine location '{}'",
                run.run_id,
                run.quarantine_dir.display()
            ));
            continue;
        }

        let is_expired = match override_older_than_days {
            Some(days) => {
                let cutoff = now - ChronoDuration::days(days as i64);
                run.created_at <= cutoff
            }
            None => run.expires_at <= now,
        };

        if !is_expired {
            continue;
        }

        let mut items_in_run = Vec::new();
        let mut run_bytes = 0u64;

        if run.quarantine_dir.exists() {
            if let Ok(entries) = fs::read_dir(&run.quarantine_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Ok(m) = fs::symlink_metadata(&p) {
                        if m.is_file() {
                            run_bytes += m.len();
                            items_in_run.push(p);
                        } else if m.is_dir() {
                            run_bytes += dir_total_bytes(&p);
                            items_in_run.push(p);
                        }
                    }
                }
            }
        }

        if dry_run {
            runs_purged += 1;
            files_sent_to_os_trash += items_in_run.len();
            bytes_purged += run_bytes;
            continue;
        }

        if !items_in_run.is_empty() {
            match trash::delete_all(&items_in_run) {
                Ok(()) => {
                    files_sent_to_os_trash += items_in_run.len();
                    bytes_purged += run_bytes;
                }
                Err(e) => {
                    warnings.push(format!(
                        "Failed moving expired run '{}' to OS Trash: {e}",
                        run.run_id
                    ));
                    continue;
                }
            }
        }

        let _ = fs::remove_dir(&run.quarantine_dir);
        journal.update_run_status(&run.run_id, "purged_to_os_trash")?;
        runs_purged += 1;
    }

    Ok(PurgeReport {
        dry_run,
        runs_purged,
        files_sent_to_os_trash,
        bytes_purged,
        warnings,
    })
}

fn dir_total_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(m) = entry.metadata() {
                sum += m.len();
            }
        }
    }
    sum
}

/// Captures BOTH logical `Size` AND exact Windows Explorer `Size on disk` (`GetCompressedFileSizeW`
/// + cluster rounding) for `target_root`, plus any external quarantine bytes for `target_root`.
pub fn capture_storage_snapshot(target_root: &Path) -> StorageSnapshot {
    let vol = query_volume_profile(target_root);
    let legacy_q = target_root.join(QUARANTINE_DIR_NAME);

    let mut active_bytes = 0u64;
    let mut active_on_disk_bytes = 0u64;
    let mut active_files = 0usize;
    let mut legacy_bloat_bytes = 0u64;

    let mut it = WalkDir::new(target_root).follow_links(false).into_iter();
    while let Some(Ok(entry)) = it.next() {
        let p = entry.path();
        if p == target_root {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }

        let len = meta.len();
        let on_disk = query_file_size_on_disk(p, len, vol.cluster_size);

        if p.starts_with(&legacy_q) {
            // Leftover v0.1/v0.2 `.safaai_quarantine` inside folder WAS counted by Windows Explorer Properties!
            active_on_disk_bytes += on_disk;
            legacy_bloat_bytes += on_disk;
        } else {
            active_bytes += len;
            active_on_disk_bytes += on_disk;
            active_files += 1;
        }
    }

    // Measure external quarantine runs belonging to this folder via its external journal
    let mut quarantine_bytes = 0u64;
    let mut quarantine_files = 0usize;
    if let Ok(j) = Journal::open_existing(target_root) {
        for run in j.list_runs().unwrap_or_default() {
            if run.status == "applied"
                && run.quarantine_dir.exists()
                && Journal::is_trusted_quarantine_dir(&run.quarantine_dir, &run.run_id, target_root)
            {
                for entry in WalkDir::new(&run.quarantine_dir)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if entry.file_type().is_file() {
                        if let Ok(m) = entry.metadata() {
                            quarantine_bytes += m.len();
                            quarantine_files += 1;
                        }
                    }
                }
            }
        }
    }

    let (drive_free_bytes, drive_total_bytes) = match query_drive_space(target_root) {
        Some((free, total)) => (Some(free), Some(total)),
        None => (None, None),
    };

    StorageSnapshot {
        active_bytes,
        active_on_disk_bytes,
        active_files,
        quarantine_bytes,
        quarantine_files,
        legacy_bloat_bytes,
        drive_free_bytes,
        drive_total_bytes,
    }
}

#[cfg(windows)]
pub fn find_spacious_secondary_drive(target_root: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }
    const DRIVE_FIXED: u32 = 3;

    let current_letter = target_root
        .to_string_lossy()
        .chars()
        .next()?
        .to_ascii_uppercase();

    let mut best: Option<(u64, PathBuf)> = None;
    for letter in b'C'..=b'Z' {
        let ch = letter as char;
        if ch == current_letter {
            continue;
        }
        let root_str = format!("{ch}:\\");
        let root_path = PathBuf::from(&root_str);
        let wide: Vec<u16> = root_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if dtype != DRIVE_FIXED {
            continue;
        }

        if let Some((free_b, _)) = query_drive_space(&root_path) {
            if free_b >= MIN_EVACUATION_DRIVE_FREE {
                match &best {
                    Some((best_free, _)) if *best_free >= free_b => {}
                    _ => best = Some((free_b, root_path)),
                }
            }
        }
    }

    best.map(|(_, p)| p)
}

#[cfg(not(windows))]
pub fn find_spacious_secondary_drive(_target_root: &Path) -> Option<PathBuf> {
    None
}

#[cfg(windows)]
pub fn query_drive_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_avail = 0u64;
    let mut total_bytes = 0u64;
    let mut total_free = 0u64;

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok != 0 {
        Some((free_avail, total_bytes))
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn query_drive_space(_path: &Path) -> Option<(u64, u64)> {
    None
}

fn ensure_dir_tracking_created(
    dir: &Path,
    target_root: &Path,
    run_id: &str,
    journal: &Journal,
) -> Result<()> {
    if dir.exists() {
        return Ok(());
    }

    let mut missing = Vec::new();
    let mut cursor = Some(dir);
    while let Some(curr) = cursor {
        if curr == target_root || curr.exists() {
            break;
        }
        missing.push(curr.to_path_buf());
        cursor = curr.parent();
    }
    missing.reverse();

    for m in missing {
        fs::create_dir(&m)?;
        journal.record_created_dir(run_id, &m)?;
    }

    Ok(())
}

fn build_restored_fallback_path(original: &Path, short_run: &str) -> PathBuf {
    let parent = original.parent().unwrap_or_else(|| Path::new("."));
    let stem = original
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = original.extension().and_then(|e| e.to_str());

    match ext {
        Some(e) if !e.is_empty() => parent.join(format!("{stem} (restored-{short_run}).{e}")),
        _ => parent.join(format!("{stem} (restored-{short_run})")),
    }
}

pub fn load_last_root_hint() -> Option<PathBuf> {
    let hint_file = Journal::app_data_root().join("last_root.txt");
    let raw = fs::read_to_string(hint_file).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn save_last_root_hint(root: &Path) {
    let cfg_dir = Journal::app_data_root();
    if fs::create_dir_all(&cfg_dir).is_ok() {
        let _ = fs::write(
            cfg_dir.join("last_root.txt"),
            root.to_string_lossy().as_bytes(),
        );
    }
}
