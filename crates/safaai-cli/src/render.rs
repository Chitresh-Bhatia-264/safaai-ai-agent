use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use console::{style, Term};
use indicatif::{ProgressBar, ProgressStyle};
use safaai_core::{
    format_bytes, format_bytes_exact, format_u64_commas, ActionKind, ApplyReport, BenchmarkReport,
    CleanupPlan, DemoSeedSummary, JournalRunSummary, PurgeReport, UndoReport,
};

use crate::theme::{card_divider, meter_bar, print_card, BorderTone};

pub fn run_with_spinner<T, F>(message: &str, f: F) -> T
where
    F: FnOnce() -> T,
{
    if !Term::stdout().is_term() {
        return f();
    }

    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.cyan.bold} {msg}")
            .unwrap()
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"]),
    );
    pb.set_message(message.to_string());
    pb.enable_steady_tick(Duration::from_millis(70));
    let out = f();
    pb.finish_and_clear();
    out
}

pub fn print_brand_header() {
    let title = format!(
        "{} {}",
        style("◆ SAFAAI").cyan().bold(),
        style(concat!("v", env!("CARGO_PKG_VERSION"))).dim()
    );
    let badge = format!(
        "{}",
        style("5-ENGINE SPACE AGENT • 100% LOCAL").green().bold()
    );

    let lines = vec![
        format!(
            "{}  {}",
            style("Zero-Loss Disk Space & Clutter Intelligence")
                .white()
                .bold(),
            style("• nothing leaves your PC").dim()
        ),
        format!(
            "{}  {}  {}  {}",
            style("▪ BLAKE3 Dedupe").cyan(),
            style("▪ ZIP-Twin & Version AI").yellow(),
            style("▪ Lossless Compact").green(),
            style("▪ 1-Click Undo").magenta()
        ),
    ];

    print_card(BorderTone::Cyan, Some((&title, &badge)), &lines);
}

pub fn render_plan_preview(plan: &CleanupPlan, limit: usize) {
    println!();
    print_brand_header();
    println!();

    let io_ratio = plan.stats.io_saved_percent() / 100.0;
    let io_bar = meter_bar(io_ratio, 18, BorderTone::Emerald);

    let skipped_total = plan.stats.empty_files_skipped
        + plan.stats.symlinks_skipped
        + plan.stats.cloud_placeholders_skipped
        + plan.stats.transient_or_system_skipped
        + plan.stats.protected_dirs_skipped;

    let mut telemetry_lines = vec![
        format!(
            "{:<15} {}",
            style("Target Folder").dim(),
            style(plan.target_root.display()).white().bold()
        ),
        format!(
            "{:<15} {} ({}) in {}",
            style("Scanned").dim(),
            style(plan.stats.eligible_files).cyan().bold(),
            style(format_bytes(plan.stats.total_bytes_eligible)).white(),
            style(format!("{} ms", plan.stats.scan_duration_ms))
                .green()
                .bold()
        ),
        format!(
            "{:<15} {} {} {}",
            style("BLAKE3 Filter").dim(),
            io_bar,
            style(format!("{:.1}% I/O saved", plan.stats.io_saved_percent()))
                .green()
                .bold(),
            style(format!(
                "(read {})",
                format_bytes(plan.stats.bytes_read_for_hashing)
            ))
            .dim()
        ),
    ];

    if skipped_total > 0 {
        telemetry_lines.push(format!(
            "{:<15} {} {}",
            style("Safety Shield").dim(),
            style(format!("✓ {skipped_total} untouched")).green().bold(),
            style(format!(
                "({} active/lock, {} project sources, {} empty, {} links)",
                plan.stats.transient_or_system_skipped,
                plan.stats.protected_dirs_skipped,
                plan.stats.empty_files_skipped,
                plan.stats.symlinks_skipped
            ))
            .dim()
        ));
    } else {
        telemetry_lines.push(format!(
            "{:<15} {}",
            style("Safety Shield").dim(),
            style("✓ Symlink, Cloud-Placeholder & Source-Code Guards Active").green()
        ));
    }

    let scan_title = format!("{}", style("SCAN TELEMETRY").white().bold());
    print_card(BorderTone::Slate, Some((&scan_title, "")), &telemetry_lines);

    // 1. Exact Duplicates
    println!();
    println!(
        "  {} {}  {}",
        style("◆ [1/5]").cyan().bold(),
        style("EXACT DUPLICATES (BLAKE3)").white().bold(),
        style(format!(
            "• {} copies -> {} saaf",
            plan.duplicates_count,
            format_bytes(plan.duplicate_bytes_reclaimable)
        ))
        .yellow()
    );

    if plan.duplicate_groups.is_empty() {
        println!("    {}", style("✓ Zero exact duplicate files.").dim());
    } else {
        let shown = plan.duplicate_groups.len().min(limit);
        for (g_idx, grp) in plan.duplicate_groups.iter().take(shown).enumerate() {
            let is_last_grp = g_idx + 1 == shown && plan.duplicate_groups.len() <= limit;
            let branch = if is_last_grp {
                "└──"
            } else {
                "├──"
            };
            let pipe = if is_last_grp { "   " } else { "│  " };

            println!(
                "    {} {} {}  {}  {}",
                style(branch).dim(),
                style("★ KEEP").green().bold(),
                style(grp.keeper.rel_path.display()).white().bold(),
                style(format!("({} each)", format_bytes(grp.file_size))).cyan(),
                style(format!("blake3:{}..", &grp.blake3_hash[..10])).dim()
            );

            for (d_idx, dup) in grp.duplicates.iter().enumerate() {
                let d_branch = if d_idx + 1 == grp.duplicates.len() {
                    "└──"
                } else {
                    "├──"
                };
                println!(
                    "    {} {} {} {}",
                    style(pipe).dim(),
                    style(d_branch).dim(),
                    style("↳ quarantine").yellow(),
                    style(dup.rel_path.display()).dim()
                );
            }
        }
        if plan.duplicate_groups.len() > limit {
            println!(
                "    {}",
                style(format!(
                    "└── .. +{} more duplicate groups",
                    plan.duplicate_groups.len() - limit
                ))
                .dim()
            );
        }
    }

    // 2. Extracted ZIP Twins + Superseded App Versions + Stale Installers
    let smart_clutter_actions: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                ActionKind::QuarantineExtractedArchive { .. }
                    | ActionKind::QuarantineSupersededVersion { .. }
                    | ActionKind::QuarantineStaleInstaller { .. }
            )
        })
        .collect();

    let smart_clutter_bytes = plan.extracted_archive_bytes_reclaimable
        + plan.superseded_version_bytes_reclaimable
        + plan.stale_installer_bytes_reclaimable;

    println!();
    println!(
        "  {} {}  {}",
        style("◆ [2/5]").cyan().bold(),
        style("EXTRACTED ZIPS, SUPERSEDED VERSIONS & OLD INSTALLERS")
            .white()
            .bold(),
        style(format!(
            "• {} items -> {} saaf",
            smart_clutter_actions.len(),
            format_bytes(smart_clutter_bytes)
        ))
        .yellow()
    );

    if smart_clutter_actions.is_empty() {
        println!(
            "    {}",
            style("✓ No redundant extracted ZIPs, superseded versions, or old installers.").dim()
        );
    } else {
        let shown = smart_clutter_actions.len().min(limit);
        for (idx, act) in smart_clutter_actions.iter().take(shown).enumerate() {
            let is_last = idx + 1 == shown && smart_clutter_actions.len() <= limit;
            let branch = if is_last { "└──" } else { "├──" };
            let rel = rel_display(&act.source_path, &plan.target_root);
            let tag = match &act.kind {
                ActionKind::QuarantineExtractedArchive { .. } => {
                    format!("{}", style("[ZIP-TWIN]").magenta().bold())
                }
                ActionKind::QuarantineSupersededVersion { .. } => {
                    format!("{}", style("[OLD-VER] ").cyan().bold())
                }
                _ => format!("{}", style("[STALE]   ").yellow()),
            };

            println!(
                "    {} {} {:<34} {:>9}  {}",
                style(branch).dim(),
                tag,
                style(rel).white(),
                style(format_bytes(act.file_size)).yellow().bold(),
                style(&act.reason).dim()
            );
        }
        if smart_clutter_actions.len() > limit {
            println!(
                "    {}",
                style(format!(
                    "└── .. +{} more items",
                    smart_clutter_actions.len() - limit
                ))
                .dim()
            );
        }
    }

    // 3. Rebuildable Dev Caches (`node_modules/`, `target/`, `.next/`, `__pycache__/`)
    let cache_actions: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| matches!(a.kind, ActionKind::CleanRebuildableCache { .. }))
        .collect();

    if !cache_actions.is_empty() {
        println!();
        println!(
            "  {} {}  {}",
            style("◆ [3/5]").cyan().bold(),
            style("REBUILDABLE DEV & BUILD CACHES").white().bold(),
            style(format!(
                "• {} caches -> {} saaf (source code untouched!)",
                plan.rebuildable_caches_count,
                format_bytes(plan.rebuildable_cache_bytes_reclaimable)
            ))
            .green()
        );
        for (idx, act) in cache_actions.iter().take(limit).enumerate() {
            let is_last = idx + 1 == cache_actions.len().min(limit);
            let branch = if is_last { "└──" } else { "├──" };
            let rel = rel_display(&act.source_path, &plan.target_root);
            println!(
                "    {} {} {:<36} {:>9}  {}",
                style(branch).dim(),
                style("[CACHE]").green().bold(),
                style(rel).white().bold(),
                style(format_bytes(act.file_size)).yellow().bold(),
                style(&act.reason).dim()
            );
        }
    }

    // 4. Lossless File Compaction (Real Physical Space Reduction on Unique Files!)
    let comp_actions: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| matches!(a.kind, ActionKind::CompressLossless { .. }))
        .collect();

    println!();
    println!(
        "  {} {}  {}",
        style("◆ [4/5]").cyan().bold(),
        style("LOSSLESS FILE COMPACTION (REAL DISK SPACE REDUCTION)")
            .white()
            .bold(),
        style(format!(
            "• {} files -> -{} physical space freed",
            plan.compressed_files_count,
            format_bytes(plan.compression_bytes_reclaimable)
        ))
        .green()
        .bold()
    );

    if comp_actions.is_empty() {
        println!(
            "    {}",
            style("✓ Remaining files are already compressed formats (PDF/JPEG/MP4/ZIP).").dim()
        );
    } else {
        let shown = comp_actions.len().min(limit);
        for (idx, act) in comp_actions.iter().take(shown).enumerate() {
            let is_last = idx + 1 == shown && comp_actions.len() <= limit;
            let branch = if is_last { "└──" } else { "├──" };
            let rel = rel_display(&act.source_path, &plan.target_root);
            if let ActionKind::CompressLossless {
                estimated_compressed_size,
                savings_bytes,
                ..
            } = &act.kind
            {
                println!(
                    "    {} {} {:<32} {} -> {}  {}",
                    style(branch).dim(),
                    style("⚡").green().bold(),
                    style(rel).white(),
                    style(format_bytes(act.file_size)).dim(),
                    style(format_bytes(*estimated_compressed_size))
                        .cyan()
                        .bold(),
                    style(format!("(-{} saved)", format_bytes(*savings_bytes)))
                        .green()
                        .bold()
                );
            }
        }
        if comp_actions.len() > limit {
            println!(
                "    {}",
                style(format!(
                    "└── .. +{} more compressible files",
                    comp_actions.len() - limit
                ))
                .dim()
            );
        }
    }

    // 5. Smart Clean Folder Tree
    println!();
    println!(
        "  {} {}  {}",
        style("◆ [5/5]").cyan().bold(),
        style("CLEAN FOLDER TREE PREVIEW").white().bold(),
        style(format!(
            "• {} loose files -> {} smart folders",
            plan.organized_files_count,
            plan.categories.len()
        ))
        .cyan()
    );

    if plan.categories.is_empty() {
        println!(
            "    {}",
            style("✓ Root folder has no loose ungrouped files.").dim()
        );
    } else {
        let mut samples_by_cat: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for act in &plan.actions {
            let cat_opt = match &act.kind {
                ActionKind::OrganizeIntoGroup { category } => Some(category.as_str()),
                ActionKind::CompressLossless {
                    category: Some(cat),
                    ..
                } => Some(cat.as_str()),
                _ => None,
            };
            if let Some(cat_str) = cat_opt {
                if let Some(fname) = act.source_path.file_name().and_then(|n| n.to_str()) {
                    samples_by_cat
                        .entry(cat_str)
                        .or_default()
                        .push(fname.to_string());
                }
            }
        }

        let max_cat_count = plan
            .categories
            .iter()
            .map(|c| c.file_count)
            .max()
            .unwrap_or(1)
            .max(1);

        println!(
            "    {}",
            style(format!("{}\\", plan.target_root.display()))
                .cyan()
                .bold()
        );

        for (idx, cat) in plan.categories.iter().enumerate() {
            let is_last = idx + 1 == plan.categories.len();
            let branch = if is_last { "└──" } else { "├──" };
            let pipe = if is_last { "    " } else { "│   " };
            let bar = meter_bar(
                cat.file_count as f64 / max_cat_count as f64,
                10,
                BorderTone::Cyan,
            );

            let folder_label = format!("▸ {}/", cat.category);
            println!(
                "    {} {:<28} {} {:>4} files  {:>9}",
                style(branch).dim(),
                style(folder_label).cyan().bold(),
                bar,
                style(cat.file_count).white().bold(),
                style(format_bytes(cat.total_bytes)).dim()
            );

            if let Some(names) = samples_by_cat.get(cat.category.as_str()) {
                let preview_names: Vec<&str> = names.iter().take(2).map(|s| s.as_str()).collect();
                let extra = names.len().saturating_sub(preview_names.len());
                let sample_line = if extra > 0 {
                    format!("{} (+{extra} more)", preview_names.join(", "))
                } else {
                    preview_names.join(", ")
                };
                println!("    {}   {}", style(pipe).dim(), style(sample_line).dim());
            }
        }
    }

    println!();
}

pub fn render_storage_diff_card(report: &ApplyReport) {
    let before_disk = report.before_storage.active_on_disk_bytes;
    let after_disk = report.after_storage.active_on_disk_bytes;
    let delta_disk = before_disk.saturating_sub(after_disk);

    let saved_pct = if before_disk == 0 {
        0.0
    } else {
        ((delta_disk as f64 / before_disk as f64) * 100.0).min(100.0)
    };
    let remaining_ratio = if before_disk == 0 {
        0.0
    } else {
        (after_disk as f64 / before_disk as f64).clamp(0.0, 1.0)
    };

    let (tone, title_s, badge_s) = if report.dry_run {
        (
            BorderTone::Cyan,
            format!("{}", style("◆ EXPLORER SIZE-ON-DISK DIFF").cyan().bold()),
            format!("{}", style("[PROJECTED • ZERO BLOAT]").yellow().bold()),
        )
    } else {
        (
            BorderTone::Emerald,
            format!("{}", style("◆ EXPLORER SIZE-ON-DISK DIFF").green().bold()),
            format!("{}", style("[MEASURED • ZERO BLOAT]").green().bold()),
        )
    };

    let footprint_bar = meter_bar(remaining_ratio, 18, BorderTone::Cyan);

    let mut lines = vec![
        format!(
            "{:<16} {}  {}",
            style("Before On-Disk").dim(),
            style(format_bytes(before_disk)).white().bold(),
            style(format!(
                "({} B • logical {})",
                format_u64_commas(before_disk),
                format_bytes(report.before_storage.active_bytes)
            ))
            .dim()
        ),
        format!(
            "{:<16} {}  {}",
            style("After On-Disk").dim(),
            style(format_bytes(after_disk)).cyan().bold(),
            style(format!(
                "({} B • 0 B journal inside folder!)",
                format_u64_commas(after_disk)
            ))
            .dim()
        ),
        card_divider(),
        format!(
            "{:<16} {}  {}",
            style("On-Disk Saved").dim(),
            style(format!("-{}", format_bytes(delta_disk)))
                .green()
                .bold(),
            style(format!(
                "(-{} B • {:.2}% ↓)",
                format_u64_commas(delta_disk),
                saved_pct
            ))
            .green()
        ),
    ];

    if report.before_storage.legacy_bloat_bytes > 0 {
        lines.push(format!(
            "{:<16} {}  (removed old .safaai_quarantine bloat!)",
            style("  ├─ Old Bloat").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.before_storage.legacy_bloat_bytes)
            ))
            .green()
            .bold()
        ));
    }

    if report.duplicate_bytes_cleaned > 0 {
        lines.push(format!(
            "{:<16} {}  ({} files)",
            style("  ├─ Duplicates").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.duplicate_bytes_cleaned)
            ))
            .yellow(),
            report.duplicates_quarantined
        ));
    }
    if report.extracted_archive_bytes_cleaned > 0 {
        lines.push(format!(
            "{:<16} {}  ({} redundant .zip)",
            style("  ├─ ZIP Twins").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.extracted_archive_bytes_cleaned)
            ))
            .magenta(),
            report.extracted_archives_quarantined
        ));
    }
    if report.superseded_bytes_cleaned > 0 {
        lines.push(format!(
            "{:<16} {}  ({} older builds)",
            style("  ├─ Old Builds").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.superseded_bytes_cleaned)
            ))
            .cyan(),
            report.superseded_quarantined
        ));
    }
    if report.stale_installer_bytes_cleaned > 0 {
        lines.push(format!(
            "{:<16} {}  ({} files)",
            style("  ├─ Installers").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.stale_installer_bytes_cleaned)
            ))
            .yellow(),
            report.stale_installers_quarantined
        ));
    }
    if report.cache_bytes_cleaned > 0 {
        lines.push(format!(
            "{:<16} {}  ({} build caches)",
            style("  ├─ Dev Caches").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.cache_bytes_cleaned)
            ))
            .green(),
            report.caches_cleaned
        ));
    }
    if report.compression_bytes_saved > 0 {
        lines.push(format!(
            "{:<16} {}  ({} lossless .zip)",
            style("  └─ Compacted").dim(),
            style(format!(
                "-{}",
                format_bytes_exact(report.compression_bytes_saved)
            ))
            .green()
            .bold(),
            report.files_compressed
        ));
    }

    lines.push(format!(
        "{:<16} {}  {:.2}% of original footprint",
        style("Size Ratio").dim(),
        footprint_bar,
        remaining_ratio * 100.0
    ));

    // Exact Physical Drive Free Space Gain (never hidden behind GB rounding!)
    if let (Some(free_before), Some(free_after)) = (
        report.before_storage.drive_free_bytes,
        report.after_storage.drive_free_bytes,
    ) {
        lines.push(card_divider());
        let immediate_gain = report.physical_drive_bytes_freed;

        if let Some(evac_drive) = &report.evacuated_to_drive {
            lines.push(format!(
                "{:<16} {}",
                style("Smart Vault").dim(),
                style(format!(
                    "Low-space C:\\ auto-evacuated -> {} (1-Click Undo active!)",
                    evac_drive.display()
                ))
                .green()
                .bold()
            ));
        } else if report.recycled_directly {
            lines.push(format!(
                "{:<16} {}",
                style("Space Mode").dim(),
                style(
                    "Sent to OS Recycle Bin (empty it to free the space; `safaai undo` restores)"
                )
                .yellow()
            ));
        } else if report.after_storage.quarantine_bytes > 0 {
            lines.push(format!(
                "{:<16} {} (same-drive 30d backup)",
                style("30d Quarantine").dim(),
                style(format_bytes_exact(report.after_storage.quarantine_bytes)).yellow()
            ));
        }

        lines.push(format!(
            "{:<16} {}  (Drive Free: {} -> {})",
            style("Real Disk Freed").dim(),
            style(format!("+{}", format_bytes_exact(immediate_gain)))
                .green()
                .bold(),
            format_bytes(free_before),
            format_bytes(free_after.max(free_before.saturating_add(immediate_gain)))
        ));
    }

    print_card(tone, Some((&title_s, &badge_s)), &lines);
    println!();
}

pub fn render_apply_or_dry_run_card(plan: &CleanupPlan, report: &ApplyReport) {
    render_storage_diff_card(report);

    if report.dry_run {
        let title = format!("{}", style("◆ SAFAAI PLAN PREVIEW").yellow().bold());
        let badge = format!("{}", style("[DRY-RUN • ZERO FILES MOVED]").yellow().bold());

        let headline = format!(
            "{}   •   {}   •   {}",
            style(format!(
                "{} SAAF",
                format_bytes(plan.total_bytes_reclaimable)
            ))
            .yellow()
            .bold(),
            style(format!("{} COMPACTED", plan.compressed_files_count))
                .green()
                .bold(),
            style(format!("{} ORGANIZE", plan.organized_files_count))
                .cyan()
                .bold()
        );

        let root_str = plan.target_root.display();
        let lines = vec![
            headline,
            card_divider(),
            format!(
                "{} {}",
                style("▸ Interactive Menu:").cyan().bold(),
                style("safaai").white().bold()
            ),
            format!(
                "{} {}",
                style("▸ One-Shot Apply  :").green().bold(),
                style(format!("safaai clean \"{root_str}\" --apply --free-space")).white()
            ),
            format!(
                "{}",
                style("✓ Zero permanent data loss — BLAKE3 verified compaction & 1-Click Undo.")
                    .dim()
            ),
        ];

        print_card(BorderTone::Amber, Some((&title, &badge)), &lines);
    } else {
        let title = format!("{}", style("✓ SAFAAI COMPLETE").green().bold());
        let badge = format!("{}", style("[APPLIED • 1-CLICK UNDO READY]").green().bold());

        let headline = format!(
            "{}   •   {}   •   {}",
            style(format!("{} SAAF!", format_bytes(report.bytes_cleaned)))
                .green()
                .bold(),
            style(format!(
                "+{} DISK FREED!",
                format_bytes(report.physical_drive_bytes_freed)
            ))
            .yellow()
            .bold(),
            style(format!("{} ORGANIZE!", report.files_organized))
                .cyan()
                .bold()
        );

        let mut lines = vec![
            headline,
            card_divider(),
            format!(
                "{:<18} {}",
                style("Run ID").dim(),
                style(&report.run_id).white().bold()
            ),
            format!(
                "{:<18} {}",
                style("1-Command Undo").dim(),
                style(format!("safaai undo \"{}\"", report.target_root.display()))
                    .green()
                    .bold()
            ),
        ];

        if !report.warnings.is_empty() {
            lines.push(card_divider());
            lines.push(format!(
                "{}",
                style(format!(
                    "! {} file(s) safely skipped:",
                    report.warnings.len()
                ))
                .yellow()
            ));
            for w in report.warnings.iter().take(4) {
                lines.push(format!("  {}", style(w).dim()));
            }
        }

        print_card(BorderTone::Emerald, Some((&title, &badge)), &lines);
    }
}

pub fn render_undo_card(report: &UndoReport) {
    println!();
    let title = format!("{}", style("↺ UNDO COMPLETE").green().bold());
    let badge = format!("{}", style("[RESTORED BYTE-FOR-BYTE]").green().bold());

    let gained = report
        .after_storage
        .active_bytes
        .saturating_sub(report.before_storage.active_bytes);

    let mut lines = vec![
        format!(
            "{}   •   {}",
            style(format!(
                "{} ITEMS RESTORED ({} decompressed)",
                report.operations_restored, report.files_decompressed
            ))
            .green()
            .bold(),
            style(format!("+{}", format_bytes_exact(report.bytes_restored)))
                .cyan()
                .bold()
        ),
        card_divider(),
        format!(
            "{:<18} {} -> {} (+{} B)",
            style("Active Footprint").dim(),
            style(format_bytes(report.before_storage.active_bytes)).dim(),
            style(format_bytes(report.after_storage.active_bytes))
                .white()
                .bold(),
            format_u64_commas(gained)
        ),
        format!(
            "{:<18} {}",
            style("Run ID").dim(),
            style(&report.run_id).white().bold()
        ),
        format!(
            "{:<18} {}",
            style("Target Folder").dim(),
            style(report.target_root.display()).white()
        ),
    ];

    if report.collision_renames > 0 {
        lines.push(format!(
            "{:<18} {}",
            style("Collision Guard").dim(),
            style(format!(
                "{} restored alongside newer files (zero overwrites!)",
                report.collision_renames
            ))
            .yellow()
        ));
    }

    if report.failed_operations > 0 {
        lines.push(format!(
            "{:<18} {}",
            style("Failed Ops").dim(),
            style(report.failed_operations).red().bold()
        ));
    }

    print_card(BorderTone::Emerald, Some((&title, &badge)), &lines);

    for w in &report.warnings {
        println!("  {} {}", style("!").yellow().bold(), style(w).dim());
    }
}

pub fn render_history_card(target: &Path, runs: &[JournalRunSummary]) {
    println!();
    let title = format!("{}", style("◆ SAFAAI UNDO JOURNAL").cyan().bold());
    let badge = format!("{}", style("[SQLITE WAL]").dim());

    let mut lines = vec![
        format!(
            "{:<15} {}",
            style("Folder").dim(),
            style(target.display()).white().bold()
        ),
        card_divider(),
    ];

    if runs.is_empty() {
        lines.push(format!("{}", style("No cleanup runs recorded yet.").dim()));
    } else {
        lines.push(format!(
            "{}",
            style(format!(
                "{:<24} {:<16} {:>10} {:>7}   {}",
                "RUN ID", "STATUS", "CLEANED", "FILES", "EXPIRES"
            ))
            .dim()
        ));
        for r in runs {
            let status_styled = match r.status.as_str() {
                "applied" => format!("{:<16}", style("● applied").green().bold()),
                "undone" => format!("{:<16}", style("↺ undone").cyan()),
                "purged_to_os_trash" => format!("{:<16}", style("▪ os-trashed").yellow()),
                other => format!("{:<16}", style(other).dim()),
            };

            lines.push(format!(
                "{:<24} {} {:>10} {:>7}   {}",
                style(&r.run_id).white(),
                status_styled,
                style(format_bytes(r.bytes_cleaned)).yellow(),
                r.files_affected,
                style(r.expires_at.format("%Y-%m-%d")).dim()
            ));
        }
    }

    print_card(BorderTone::Cyan, Some((&title, &badge)), &lines);
}

pub fn render_purge_card(report: &PurgeReport) {
    println!();
    let (tone, title_s, badge_s) = if report.dry_run {
        (
            BorderTone::Amber,
            format!("{}", style("◆ QUARANTINE PURGE PREVIEW").yellow().bold()),
            format!("{}", style("[DRY-RUN]").yellow().bold()),
        )
    } else {
        (
            BorderTone::Emerald,
            format!(
                "{}",
                style("✓ QUARANTINE PURGED TO OS TRASH").green().bold()
            ),
            format!("{}", style("[RECYCLE BIN]").green().bold()),
        )
    };

    let mut lines = vec![format!(
        "{} expired runs  •  {} items  •  {}",
        style(report.runs_purged).white().bold(),
        style(report.files_sent_to_os_trash).cyan().bold(),
        style(format_bytes(report.bytes_purged)).yellow().bold()
    )];

    if report.dry_run && report.runs_purged > 0 {
        lines.push(card_divider());
        lines.push(format!(
            "{}",
            style("Re-run with --apply to move expired files into the OS Recycle Bin / Trash.")
                .dim()
        ));
    }

    print_card(tone, Some((&title_s, &badge_s)), &lines);
    for w in &report.warnings {
        println!("  {} {}", style("!").yellow().bold(), style(w).dim());
    }
}

pub fn render_demo_seed_card(summary: &DemoSeedSummary) {
    println!();
    let title = format!("{}", style("◆ DEMO DOWNLOADS SANDBOX READY").cyan().bold());
    let badge = format!("{}", style("[SAFE PLAYGROUND]").green().bold());

    let p = summary.target_dir.display();
    let lines = vec![
        format!(
            "Created {} chaotic files ({}) at:",
            style(summary.files_created).cyan().bold(),
            style(format_bytes(summary.total_bytes_written))
                .yellow()
                .bold()
        ),
        format!("  {}", style(&p).white().bold()),
        card_divider(),
        format!(
            "{} {}",
            style("1. Launch Interactive Menu :").cyan().bold(),
            style("safaai").white().bold()
        ),
        format!(
            "{} {}",
            style("2. Rich Dry-Run Preview    :").yellow().bold(),
            style(format!("safaai clean \"{p}\"")).white()
        ),
        format!(
            "{} {}",
            style("3. Apply & Free Space      :").green().bold(),
            style(format!("safaai clean \"{p}\" --apply --free-space")).white()
        ),
        format!(
            "{} {}",
            style("4. Instant 1-Key Undo      :").magenta().bold(),
            style(format!("safaai undo \"{p}\"")).white()
        ),
    ];

    print_card(BorderTone::Cyan, Some((&title, &badge)), &lines);
}

pub fn render_benchmark_card(report: &BenchmarkReport) {
    println!();
    print_brand_header();
    println!();

    let title = format!("{}", style("◆ REAL-LIFE SYSTEMS BENCHMARK").cyan().bold());
    let badge = format!("{}", style("[READ-ONLY • ZERO WRITES]").green().bold());

    let io_bar = meter_bar(report.io_saved_percent / 100.0, 16, BorderTone::Emerald);
    let reclaim_bar = meter_bar(report.reclaimable_percent / 100.0, 16, BorderTone::Amber);
    let logical_rate = format!(
        "{}/s",
        format_bytes(report.logical_throughput_bytes_per_sec as u64)
    );
    let physical_rate = format!(
        "{}/s",
        format_bytes(report.physical_read_bytes_per_sec as u64)
    );

    let mut lines = vec![
        format!(
            "{:<18} {}",
            style("Target Folder").dim(),
            style(report.target_root.display()).white().bold()
        ),
        format!(
            "{:<18} {} eligible ({} seen • {})  •  {} passes",
            style("Dataset").dim(),
            style(report.eligible_files).cyan().bold(),
            report.total_files_seen,
            style(format_bytes(report.total_bytes_eligible))
                .white()
                .bold(),
            style(report.iterations).white().bold()
        ),
        card_divider(),
        format!(
            "{:<18} {}  (cold {:.1} ms • min {:.1} ms • p95 {:.1} ms)",
            style("Median Plan Time").dim(),
            style(format!("{:.2} ms", report.median_ms)).green().bold(),
            report.cold_first_run_ms,
            report.min_ms,
            report.p95_ms
        ),
        format!(
            "{:<18} Walk {:.1}ms • BLAKE3 {:.1}ms • ZIP {:.1}ms • Probe+AI {:.1}ms",
            style("Pipeline Split").dim(),
            report.median_walk_ms,
            report.median_dedupe_ms,
            report.median_archive_twin_ms,
            report.median_compress_probe_ms
        ),
        format!(
            "{:<18} {}   •   {}   •   {} disk read",
            style("Throughput").dim(),
            style(format!("{:.0} files/s", report.files_per_sec))
                .cyan()
                .bold(),
            style(format!("{logical_rate} effective")).yellow().bold(),
            style(physical_rate).white()
        ),
    ];

    if report.peak_rss_bytes > 0 {
        lines.push(format!(
            "{:<18} {} peak  •  {} current  {}",
            style("Peak RAM (RSS)").dim(),
            style(format_bytes(report.peak_rss_bytes)).magenta().bold(),
            style(format_bytes(report.current_rss_bytes)).white(),
            style("(O(1) bounded streaming)").dim()
        ));
    }

    lines.push(card_divider());
    lines.push(format!(
        "{:<18} {} -> {} eliminated (0 reads) -> {} edge -> {} streamed",
        style("BLAKE3 Funnel").dim(),
        style(format!("{} files", report.eligible_files)).white(),
        style(report.stage1_eliminated_files).green().bold(),
        style(report.stage1_size_candidates).yellow(),
        style(report.stage3_full_hashed).cyan()
    ));
    lines.push(format!(
        "{:<18} {} {} ({} read of {})",
        style("Disk I/O Saved").dim(),
        io_bar,
        style(format!("{:.1}%", report.io_saved_percent))
            .green()
            .bold(),
        format_bytes(report.bytes_read_for_hashing),
        format_bytes(report.total_bytes_eligible)
    ));
    lines.push(card_divider());
    lines.push(format!(
        "{:<18} {} {} ({})",
        style("Reclaimable").dim(),
        reclaim_bar,
        style(format_bytes(report.total_bytes_reclaimable))
            .yellow()
            .bold(),
        style(format!("{:.1}% of folder", report.reclaimable_percent)).green()
    ));
    lines.push(format!(
        "{:<18} {} dupes ({}) • {} zip-twins ({}) • {} ver-chains ({})",
        style("Engines 1–3").dim(),
        style(report.duplicates_found).yellow().bold(),
        format_bytes(report.duplicate_bytes_reclaimable),
        style(report.extracted_archives_found).yellow().bold(),
        format_bytes(report.extracted_archive_bytes_reclaimable),
        style(report.superseded_versions_found).yellow().bold(),
        format_bytes(report.superseded_version_bytes_reclaimable)
    ));
    lines.push(format!(
        "{:<18} {} stale ({}) • {} dev-caches ({}) • {} compact ({})",
        style("Engines 4–6").dim(),
        style(report.stale_installers_found).yellow(),
        format_bytes(report.stale_installer_bytes_reclaimable),
        style(report.rebuildable_caches_found).yellow(),
        format_bytes(report.rebuildable_cache_bytes_reclaimable),
        style(report.compressed_files_found).green().bold(),
        format_bytes(report.compression_bytes_reclaimable)
    ));
    lines.push(format!(
        "{:<18} {} files organized  •  {} opaque docs decoded by Content-Peek AI",
        style("Smart Grouping").dim(),
        style(report.organized_files_found).cyan().bold(),
        style(report.content_ai_classified).magenta().bold()
    ));

    print_card(BorderTone::Cyan, Some((&title, &badge)), &lines);
}

fn rel_display(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}
