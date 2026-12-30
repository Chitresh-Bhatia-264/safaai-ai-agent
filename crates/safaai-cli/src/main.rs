mod render;
mod theme;
mod tui;
mod webui;
mod wizard;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use console::style;
use safaai_core::{
    benchmark_folder, build_cleanup_plan, execute_plan, find_spacious_secondary_drive,
    load_last_root_hint, purge_expired_quarantine, seed_chaotic_downloads, seed_synthetic_workload,
    undo_run, ExecutionOptions, Journal, QuarantineStrategy, ScanConfig, DEFAULT_QUARANTINE_DAYS,
    DEFAULT_STALE_INSTALLER_DAYS,
};

use crate::render::{
    render_apply_or_dry_run_card, render_benchmark_card, render_demo_seed_card,
    render_history_card, render_plan_preview, render_purge_card, render_undo_card,
    run_with_spinner,
};

#[derive(Parser, Debug)]
#[command(
    name = "safaai",
    version,
    about = "◆ Safaai — Beautiful, safe-by-design local folder cleaner (BLAKE3 dedupe, smart tree, 30-day quarantine, 1-Key Undo)"
)]
struct Cli {
    /// Disable ANSI colors in terminal output
    #[arg(long, global = true)]
    no_color: bool,

    /// Allow file-changing commands while running as Administrator / root (not recommended:
    /// elevation lets mistakes reach other users' files and system locations)
    #[arg(long, global = true)]
    allow_elevated: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Open the Safaai dashboard in your browser (served locally by this binary; nothing leaves your PC)
    Ui {
        /// Port to listen on (127.0.0.1 only). Defaults to a random free port.
        #[arg(long, default_value_t = 0)]
        port: u16,

        /// Print the dashboard link instead of opening the default browser
        #[arg(long)]
        no_open: bool,

        /// Minimum age in days before installers/archives become quarantine candidates
        #[arg(long, default_value_t = DEFAULT_STALE_INSTALLER_DAYS)]
        stale_days: u64,

        /// Days to retain quarantined files before expiry
        #[arg(long, default_value_t = DEFAULT_QUARANTINE_DAYS)]
        retention_days: u64,
    },

    /// Launch the full-screen interactive Terminal UI (browse tree, toggle files with Space, 1-key Apply & Undo)
    Tui {
        /// Folder to inspect and clean (defaults to last cleaned folder)
        folder: Option<PathBuf>,

        /// Disable automatic semantic folder grouping
        #[arg(long)]
        no_group: bool,

        /// Minimum age in days before installers/archives become quarantine candidates
        #[arg(long, default_value_t = DEFAULT_STALE_INSTALLER_DAYS)]
        stale_days: u64,

        /// Days to retain quarantined files before expiry
        #[arg(long, default_value_t = DEFAULT_QUARANTINE_DAYS)]
        retention_days: u64,
    },

    /// Scan a folder, render a rich visual plan preview (default: dry-run), or execute with --apply
    Clean {
        /// Folder to scan and clean (e.g. ~/Downloads)
        folder: PathBuf,

        /// Actually apply the plan (default is safe dry-run preview without touching disk)
        #[arg(long)]
        apply: bool,

        /// Move clutter off this drive when a spacious second drive exists; otherwise send it to the OS
        /// Recycle Bin (space is freed once the Recycle Bin is emptied; `undo` can restore until then)
        #[arg(long)]
        free_space: bool,

        /// Disable automatic semantic folder grouping (only find duplicates & stale installers)
        #[arg(long)]
        no_group: bool,

        /// Minimum age in days before installers/archives become quarantine candidates
        #[arg(long, default_value_t = DEFAULT_STALE_INSTALLER_DAYS)]
        stale_days: u64,

        /// Days to retain quarantined files before they expire
        #[arg(long, default_value_t = DEFAULT_QUARANTINE_DAYS)]
        retention_days: u64,

        /// Re-verify full BLAKE3 hash of every file right before moving
        #[arg(long)]
        verify_hashes: bool,

        /// Maximum directory recursion depth
        #[arg(long)]
        max_depth: Option<usize>,

        /// Maximum preview items shown per section in terminal output
        #[arg(long, default_value_t = 10)]
        preview_limit: usize,

        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Read-only scan & visual tree preview (optionally export plan JSON)
    Scan {
        /// Folder to scan
        folder: PathBuf,

        /// Disable semantic folder grouping in plan
        #[arg(long)]
        no_group: bool,

        /// Minimum age in days for stale installers/archives
        #[arg(long, default_value_t = DEFAULT_STALE_INSTALLER_DAYS)]
        stale_days: u64,

        /// Optional file path to save the full CleanupPlan JSON
        #[arg(long)]
        export_plan: Option<PathBuf>,

        /// Maximum preview items shown per section
        #[arg(long, default_value_t = 10)]
        preview_limit: usize,

        /// Output full plan as JSON to stdout
        #[arg(long)]
        json: bool,
    },

    /// Undo the latest (or specified) cleanup run in 1 command via the SQLite WAL journal
    Undo {
        /// Target folder that was cleaned (defaults to most recently cleaned folder)
        folder: Option<PathBuf>,

        /// Optional Run ID (or prefix) to undo; defaults to latest applied run
        #[arg(long)]
        run: Option<String>,

        /// Output JSON report
        #[arg(long)]
        json: bool,
    },

    /// View cleanup & undo run history from the folder's SQLite WAL journal
    History {
        /// Target folder (defaults to most recently cleaned folder)
        folder: Option<PathBuf>,

        /// Output JSON list
        #[arg(long)]
        json: bool,
    },

    /// Move expired 30-day quarantine files to OS Recycle Bin / Trash (dry-run by default)
    Purge {
        /// Target folder (defaults to most recently cleaned folder)
        folder: Option<PathBuf>,

        /// Override expiry check with custom age in days (e.g. 30)
        #[arg(long)]
        older_than_days: Option<u64>,

        /// Actually move expired quarantine items to OS Recycle Bin / Trash
        #[arg(long)]
        apply: bool,

        /// Output JSON report
        #[arg(long)]
        json: bool,
    },

    /// Export the sealed Cleanup Receipt of a run: what moved, where, fingerprints, and how to undo
    Receipt {
        /// Folder that was cleaned (defaults to most recently cleaned folder)
        folder: Option<PathBuf>,

        /// Run ID (or prefix); defaults to the latest run
        #[arg(long)]
        run: Option<String>,

        /// Export machine-readable JSON instead of Markdown
        #[arg(long)]
        json: bool,

        /// Write the receipt to this file instead of the terminal
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Check that an exported JSON Cleanup Receipt has not been edited
    VerifyReceipt {
        /// Path to a receipt exported with `safaai receipt --json`
        file: PathBuf,
    },

    /// Show the IT policy (policy.toml) that applies on this machine
    Policy {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate a realistic chaotic Downloads sandbox folder for safe testing & demos
    DemoSeed {
        /// Directory to create/populate with sample duplicates, installers, bills, notes & screenshots
        #[arg(default_value = "./demo-downloads")]
        target_dir: PathBuf,
    },

    /// Run a strictly read-only performance benchmark (walk + 3-stage BLAKE3 + planner)
    Bench {
        /// Folder to benchmark (strictly read-only — zero files modified or created)
        folder: PathBuf,

        /// Number of benchmark iterations to measure min / median / p95
        #[arg(long, default_value_t = 7)]
        iterations: usize,

        /// Optional: populate a NEW synthetic folder with N files before benchmarking (refuses non-empty dirs!)
        #[arg(long)]
        seed_synthetic_files: Option<usize>,

        /// Output copy-pasteable GitHub Markdown benchmark table
        #[arg(long)]
        markdown: bool,

        /// Output JSON benchmark report
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.no_color || std::env::var_os("NO_COLOR").is_some() {
        console::set_colors_enabled(false);
        console::set_colors_enabled_stderr(false);
    }

    if let Err(err) = run(cli) {
        eprintln!("\n  {} {}", style("✖ Error:").red().bold(), err);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Commands that can move, compress, restore or trash files.
fn changes_files(command: Option<&Commands>) -> bool {
    match command {
        None => true, // interactive wizard can apply
        Some(Commands::Tui { .. }) | Some(Commands::Undo { .. }) | Some(Commands::Ui { .. }) => {
            true
        }
        Some(Commands::Clean { apply, .. }) | Some(Commands::Purge { apply, .. }) => *apply,
        _ => false,
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    if changes_files(cli.command.as_ref())
        && !cli.allow_elevated
        && safaai_core::safety::is_elevated()
    {
        return Err("Refusing to change files while running as Administrator / root. \
             Re-run from a normal (non-elevated) terminal, or pass --allow-elevated if this is intentional."
            .into());
    }

    let Some(command) = cli.command else {
        return wizard::run_interactive_wizard();
    };

    match command {
        Commands::Ui {
            port,
            no_open,
            stale_days,
            retention_days,
        } => {
            if !safaai_core::EffectivePolicy::system()?.allows_dashboard() {
                return Err(
                    "The browser dashboard is turned off by your organization's Safaai policy. \
                     Use `safaai clean` or `safaai tui` instead."
                        .into(),
                );
            }
            webui::run(webui::UiOptions {
                port,
                open_browser: !no_open,
                stale_days,
                retention_days,
                allow_elevated: cli.allow_elevated,
            })?;
        }
        Commands::Tui {
            folder,
            no_group,
            stale_days,
            retention_days,
        } => {
            let target = resolve_folder_or_hint(folder)?;
            let mut cfg = ScanConfig::new(&target);
            cfg.include_grouping = !no_group;
            cfg.stale_installer_days = stale_days;
            cfg.quarantine_retention_days = retention_days;

            tui::run_tui(cfg)?;
        }

        Commands::Clean {
            folder,
            apply,
            free_space,
            no_group,
            stale_days,
            retention_days,
            verify_hashes,
            max_depth,
            preview_limit,
            json,
        } => {
            let mut cfg = ScanConfig::new(&folder);
            cfg.include_grouping = !no_group;
            cfg.stale_installer_days = stale_days;
            cfg.quarantine_retention_days = retention_days;
            cfg.max_depth = max_depth;

            let plan = if json {
                build_cleanup_plan(&cfg)?
            } else {
                run_with_spinner(
                    "Running 5-Engine Scan (BLAKE3, ZIP-Twins, Version AI, Dev Caches & Lossless Probe)...",
                    || build_cleanup_plan(&cfg),
                )?
            };

            let strategy = if free_space {
                if find_spacious_secondary_drive(&plan.target_root).is_some() {
                    QuarantineStrategy::SmartAuto
                } else {
                    QuarantineStrategy::OsRecycleBin
                }
            } else {
                QuarantineStrategy::SmartAuto
            };

            let exec_opts = ExecutionOptions {
                dry_run: !apply,
                retention_days,
                verify_hashes_before_move: verify_hashes,
                quarantine_strategy: strategy,
            };

            let report = if json || exec_opts.dry_run {
                execute_plan(&plan, &exec_opts)?
            } else {
                run_with_spinner(
                    "Applying atomic moves & writing SQLite WAL undo journal...",
                    || execute_plan(&plan, &exec_opts),
                )?
            };

            if json {
                let payload = serde_json::json!({
                    "plan": plan,
                    "report": report,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Ok(());
            }

            render_plan_preview(&plan, preview_limit);
            render_apply_or_dry_run_card(&plan, &report);
            println!();
        }

        Commands::Scan {
            folder,
            no_group,
            stale_days,
            export_plan,
            preview_limit,
            json,
        } => {
            let mut cfg = ScanConfig::new(&folder);
            cfg.include_grouping = !no_group;
            cfg.stale_installer_days = stale_days;

            let plan = if json {
                build_cleanup_plan(&cfg)?
            } else {
                run_with_spinner(
                    "Scanning folder & computing 3-stage BLAKE3 fingerprints...",
                    || build_cleanup_plan(&cfg),
                )?
            };

            if let Some(out_path) = export_plan {
                let serialized = serde_json::to_string_pretty(&plan)?;
                fs::write(&out_path, serialized)?;
                if !json {
                    println!(
                        "\n  {} Saved CleanupPlan JSON -> {}",
                        style("✓").green().bold(),
                        style(out_path.display()).cyan()
                    );
                }
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                let preview_report = execute_plan(&plan, &ExecutionOptions::default())?;
                render_plan_preview(&plan, preview_limit);
                render_apply_or_dry_run_card(&plan, &preview_report);
                println!();
            }
        }

        Commands::Undo { folder, run, json } => {
            let target = resolve_folder_or_hint(folder)?;
            let report = if json {
                undo_run(&target, run.as_deref())?
            } else {
                run_with_spinner("Restoring files from SQLite WAL undo journal...", || {
                    undo_run(&target, run.as_deref())
                })?
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            render_undo_card(&report);
            println!();
        }

        Commands::History { folder, json } => {
            let target = resolve_folder_or_hint(folder)?;
            let abs_target = std::path::absolute(&target)?;
            let journal = Journal::open_existing(&abs_target)?;
            let runs = journal.list_runs()?;

            if json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
                return Ok(());
            }

            render_history_card(&abs_target, &runs);
            println!();
        }

        Commands::Purge {
            folder,
            older_than_days,
            apply,
            json,
        } => {
            let target = resolve_folder_or_hint(folder)?;
            let report = purge_expired_quarantine(&target, older_than_days, !apply)?;

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            render_purge_card(&report);
            println!();
        }

        Commands::Receipt {
            folder,
            run,
            json,
            out,
        } => {
            let target = resolve_folder_or_hint(folder)?;
            let receipt = safaai_core::build_receipt(&target, run.as_deref())?;
            let text = if json {
                serde_json::to_string_pretty(&receipt)?
            } else {
                safaai_core::render_markdown(&receipt)
            };
            let integrity = match receipt.integrity {
                safaai_core::Integrity::Verified => style("verified ✓").green().bold(),
                safaai_core::Integrity::Modified => style("MODIFIED ⚠").red().bold(),
                safaai_core::Integrity::Unsealed => style("unsealed").yellow(),
            };
            match out {
                Some(path) => {
                    fs::write(&path, text)?;
                    println!(
                        "\n  Receipt for run {} saved to {}  (integrity: {integrity})",
                        receipt.run_id,
                        path.display()
                    );
                }
                None => println!("{text}"),
            }
            if receipt.integrity == safaai_core::Integrity::Modified {
                return Err("this run's journal was edited after it was sealed".into());
            }
        }
        Commands::VerifyReceipt { file } => {
            let text = fs::read_to_string(&file)?;
            match safaai_core::verify_receipt_json(&text)? {
                safaai_core::ReceiptCheck::Valid { run_id, operations } => println!(
                    "\n  {} Receipt for run {run_id} is intact ({operations} operations).",
                    style("✓").green().bold()
                ),
                safaai_core::ReceiptCheck::Tampered { expected, computed } => {
                    return Err(format!(
                        "receipt has been edited: expected root {expected}, recomputed {computed}"
                    )
                    .into());
                }
            }
        }
        Commands::Policy { json } => {
            let policy = safaai_core::EffectivePolicy::system()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&policy)?);
            } else if !policy.is_managed() {
                println!("\n  No organization policy is installed on this machine.");
                println!("  (See docs/ENTERPRISE.md to deploy one as policy.toml.)");
            } else {
                println!(
                    "\n  {}",
                    style("Managed by your organization").cyan().bold()
                );
                for (source, _) in &policy.layers {
                    println!("  Policy file: {}", source.display());
                }
                for rule in policy.describe() {
                    println!("   • {rule}");
                }
            }
        }
        Commands::DemoSeed { target_dir } => {
            let summary = seed_chaotic_downloads(&target_dir)?;
            render_demo_seed_card(&summary);
            println!();
        }

        Commands::Bench {
            folder,
            iterations,
            seed_synthetic_files,
            markdown,
            json,
        } => {
            if let Some(n) = seed_synthetic_files {
                if folder.exists() && fs::read_dir(&folder)?.next().is_some() {
                    return Err(format!(
                        "Refusing --seed-synthetic-files on non-empty directory '{}'",
                        folder.display()
                    )
                    .into());
                }
                if json || markdown {
                    seed_synthetic_workload(&folder, n)?;
                } else {
                    run_with_spinner(
                        &format!("Seeding {n} synthetic files for isolated benchmark..."),
                        || seed_synthetic_workload(&folder, n),
                    )?;
                }
            }

            let cfg = ScanConfig::new(&folder);
            let report = if json || markdown {
                benchmark_folder(&cfg, iterations)?
            } else {
                run_with_spinner(
                    &format!("Running {iterations} read-only benchmark iterations..."),
                    || benchmark_folder(&cfg, iterations),
                )?
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if markdown {
                print!("{}", report.to_markdown_report());
            } else {
                render_benchmark_card(&report);
                println!();
            }
        }
    }

    Ok(())
}

fn resolve_folder_or_hint(folder: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(f) = folder {
        return Ok(f);
    }
    load_last_root_hint().ok_or_else(|| {
        "Please provide a target folder path (e.g. `safaai tui ./demo-downloads`).".to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::measure_text_width;

    #[test]
    fn cli_parses_tui_and_clean_subcommands() {
        let zero_arg = Cli::try_parse_from(["safaai"]).unwrap();
        assert!(
            zero_arg.command.is_none(),
            "Zero-arg `safaai` must open interactive wizard"
        );

        let parsed = Cli::try_parse_from(["safaai", "tui", "./demo-downloads"]).unwrap();
        assert!(matches!(parsed.command, Some(Commands::Tui { .. })));

        // Elevation guard only applies to commands that can change files.
        let changes =
            |args: &[&str]| changes_files(Cli::try_parse_from(args).unwrap().command.as_ref());
        assert!(changes(&["safaai"]));
        assert!(changes(&["safaai", "tui", "x"]));
        assert!(changes(&["safaai", "undo", "x"]));
        assert!(changes(&["safaai", "clean", "x", "--apply"]));
        assert!(!changes(&["safaai", "clean", "x"]));
        assert!(!changes(&["safaai", "scan", "x"]));
        assert!(!changes(&["safaai", "purge", "x"]));
        assert!(changes(&["safaai", "purge", "x", "--apply"]));
        assert!(
            Cli::try_parse_from(["safaai", "--allow-elevated", "undo"])
                .unwrap()
                .allow_elevated
        );

        let parsed_clean = Cli::try_parse_from(["safaai", "clean", "./demo-downloads"]).unwrap();
        match parsed_clean.command {
            Some(Commands::Clean { apply, .. }) => assert!(!apply, "Default must be safe dry-run"),
            _ => panic!("Expected Clean"),
        }

        let parsed_bench =
            Cli::try_parse_from(["safaai", "bench", "./demo-downloads", "--markdown"]).unwrap();
        match parsed_bench.command {
            Some(Commands::Bench { markdown, .. }) => assert!(markdown),
            _ => panic!("Expected Bench"),
        }
    }

    #[test]
    fn clean_pasted_path_handles_explorer_quotes_and_drag_drop() {
        assert_eq!(
            crate::wizard::clean_pasted_path("  \"E:\\RUST Agent\\downl\" \r\n"),
            "E:\\RUST Agent\\downl"
        );
        assert_eq!(
            crate::wizard::clean_pasted_path("& 'E:\\RUST Agent\\downl'"),
            "E:\\RUST Agent\\downl"
        );
    }

    #[test]
    fn meter_bar_has_exact_display_width() {
        let bar = crate::theme::meter_bar(0.65, 18, crate::theme::BorderTone::Emerald);
        assert_eq!(measure_text_width(&bar), 18);
    }
}
