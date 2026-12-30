use std::io::{self, Write};
use std::path::{Path, PathBuf};

use console::{style, Key, Term};
use safaai_core::{
    benchmark_folder, build_cleanup_plan, execute_plan, find_spacious_secondary_drive,
    format_bytes_exact, load_last_root_hint, undo_run, ExecutionOptions, Journal,
    QuarantineStrategy, ScanConfig,
};

use crate::render::{
    print_brand_header, render_apply_or_dry_run_card, render_benchmark_card, render_history_card,
    render_plan_preview, render_undo_card, run_with_spinner,
};
use crate::tui;

pub fn run_interactive_wizard() -> Result<(), Box<dyn std::error::Error>> {
    let term = Term::stdout();

    loop {
        println!();
        print_brand_header();
        println!();

        println!(
            "  {}",
            style("Choose an action (just press a number key):")
                .white()
                .bold()
        );
        println!();
        println!(
            "    {}  Paste folder path  {}  {}",
            style("[1]").cyan().bold(),
            style("->").dim(),
            style("5-Engine Scan, Space Diff & Clean Preview (Dry-Run)")
                .white()
                .bold()
        );
        println!(
            "    {}  Interactive TUI    {}  {}",
            style("[2]").cyan().bold(),
            style("->").dim(),
            style("Full-screen dashboard (paste path & toggle files)").white()
        );
        println!(
            "    {}  Benchmark Speed    {}  {}",
            style("[3]").cyan().bold(),
            style("->").dim(),
            style("Real-life read-only speed benchmark (paste path)").white()
        );
        println!(
            "    {}  1-Click Undo       {}  {}",
            style("[4]").green().bold(),
            style("->").dim(),
            style("Restore & decompress files from SQLite Undo Journal").white()
        );
        println!(
            "    {}  Cleanup History    {}  {}",
            style("[5]").cyan().bold(),
            style("->").dim(),
            style("View past runs & 30-day quarantine status").white()
        );
        println!("    {}  Exit", style("[0]").red().bold());
        println!();

        let choice = prompt_menu_key(&term, "  Press [1-5] or [0] to exit: ")?;

        match choice {
            '1' => {
                if let Some(folder) = prompt_folder_path("Paste folder path to scan", None)? {
                    inspect_folder_flow(&term, folder)?;
                }
            }
            '2' => {
                if let Some(folder) = prompt_folder_path(
                    "Paste folder path for Full-Screen TUI",
                    load_last_root_hint(),
                )? {
                    let cfg = ScanConfig::new(&folder);
                    if let Err(e) = tui::run_tui(cfg) {
                        println!("\n  {} {e}", style("✖ Error:").red().bold());
                    }
                }
            }
            '3' => {
                if let Some(folder) =
                    prompt_folder_path("Paste folder path to benchmark (read-only)", None)?
                {
                    run_benchmark_flow(&folder);
                }
            }
            '4' => {
                if let Some(folder) =
                    prompt_folder_path("Paste folder path to Undo", load_last_root_hint())?
                {
                    match run_with_spinner(
                        "Restoring & decompressing files from SQLite WAL journal...",
                        || undo_run(&folder, None),
                    ) {
                        Ok(rep) => render_undo_card(&rep),
                        Err(e) => println!("\n  {} {e}", style("! Note:").yellow().bold()),
                    }
                }
            }
            '5' => {
                if let Some(folder) =
                    prompt_folder_path("Paste folder path to view history", load_last_root_hint())?
                {
                    match std::path::absolute(&folder)
                        .map_err(safaai_core::SafaaiError::from)
                        .and_then(|abs| {
                            let j = Journal::open_existing(&abs)?;
                            Ok((abs, j.list_runs()?))
                        }) {
                        Ok((abs, runs)) => render_history_card(&abs, &runs),
                        Err(e) => println!("\n  {} {e}", style("! Note:").yellow().bold()),
                    }
                }
            }
            '0' | 'q' | 'Q' | '\x1b' => {
                println!("\n  {}\n", style("Bye! Stay clutter-free ✨").cyan());
                break;
            }
            _ => {
                println!(
                    "  {}",
                    style("Please press a number between 1 and 5 (or 0 to exit).").yellow()
                );
            }
        }
    }

    Ok(())
}

pub fn inspect_folder_flow(
    term: &Term,
    mut folder: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        let cfg = ScanConfig::new(&folder);
        let plan = match run_with_spinner(
            "Running 5-Engine Scan (BLAKE3, ZIP-Twins, Version AI, Dev Caches & Lossless Probe)...",
            || build_cleanup_plan(&cfg),
        ) {
            Ok(p) => p,
            Err(e) => {
                println!("\n  {} {e}\n", style("✖ Cannot scan folder:").red().bold());
                return Ok(());
            }
        };

        // Preview in SmartAuto strategy so low-space drives show real physical evacuation savings!
        let has_evac_drive = find_spacious_secondary_drive(&plan.target_root).is_some();
        let default_reclaim_strategy = if has_evac_drive {
            QuarantineStrategy::SmartAuto
        } else {
            QuarantineStrategy::OsRecycleBin
        };

        let preview_opts = ExecutionOptions {
            dry_run: true,
            quarantine_strategy: default_reclaim_strategy,
            ..Default::default()
        };
        let preview_rep = execute_plan(&plan, &preview_opts)?;

        render_plan_preview(&plan, 8);
        render_apply_or_dry_run_card(&plan, &preview_rep);

        println!();
        println!(
            "  {} {}",
            style("Next step for:").dim(),
            style(plan.target_root.display()).white().bold()
        );
        println!(
            "    {}  Apply & Free Disk Space  {}",
            style("[1]").green().bold(),
            style(if has_evac_drive {
                "(moves clutter to your spacious drive + lossless compact; 1-Click Undo)"
            } else {
                "(sends clutter to Recycle Bin + lossless compact; empty the Recycle Bin to free the space; Undo restores)"
            })
            .dim()
        );
        println!(
            "    {}  Apply with Same-Drive 30d Quarantine {}",
            style("[2]").cyan().bold(),
            style("(keeps .safaai_quarantine inside this folder)").dim()
        );
        println!(
            "    {}  Open in Full-Screen TUI              {}",
            style("[3]").cyan().bold(),
            style("(toggle individual files with Space)").dim()
        );
        println!(
            "    {}  Run Speed Benchmark on this folder   {}",
            style("[4]").yellow().bold(),
            style("(read-only)").dim()
        );
        println!(
            "    {}  Paste another folder path",
            style("[5]").cyan().bold()
        );
        println!(
            "    {}  Back to Main Menu   •   {} Exit",
            style("[6]").dim(),
            style("[0]").red().bold()
        );
        println!();

        let next_key = prompt_menu_key(term, "  Select [1-6] or [0]: ")?;
        match next_key {
            '1' | '2' => {
                if plan.actions.is_empty() {
                    println!(
                        "\n  {}",
                        style("✓ Folder is already clean & maximally compact — nothing to change!")
                            .green()
                    );
                    return Ok(());
                }

                let chosen_strategy = if next_key == '1' {
                    default_reclaim_strategy
                } else {
                    QuarantineStrategy::SameDrive
                };

                println!();
                let confirm = prompt_menu_key(
                    term,
                    &format!(
                        "  Confirm executing {} actions (-{} active space)? [y/N]: ",
                        plan.actions.len(),
                        format_bytes_exact(plan.total_bytes_reclaimable),
                    ),
                )?;

                if matches!(confirm, 'y' | 'Y') {
                    let opts = ExecutionOptions {
                        dry_run: false,
                        retention_days: cfg.quarantine_retention_days,
                        verify_hashes_before_move: false,
                        quarantine_strategy: chosen_strategy,
                    };
                    match run_with_spinner(
                        "Executing 5-Engine Cleanup & verifying BLAKE3 checksums...",
                        || execute_plan(&plan, &opts),
                    ) {
                        Ok(applied) => {
                            println!();
                            render_apply_or_dry_run_card(&plan, &applied);
                            println!();
                            let after = prompt_menu_key(
                                term,
                                "  Press [u] to Undo immediately, or [Enter] to return to menu: ",
                            )?;
                            if matches!(after, 'u' | 'U') {
                                match undo_run(&plan.target_root, Some(&applied.run_id)) {
                                    Ok(u) => render_undo_card(&u),
                                    Err(e) => {
                                        println!("\n  {} {e}", style("✖ Undo error:").red().bold())
                                    }
                                }
                            }
                        }
                        Err(e) => println!("\n  {} {e}", style("✖ Apply error:").red().bold()),
                    }
                } else {
                    println!(
                        "  {}",
                        style("Cancelled — zero files were touched.").yellow()
                    );
                }
                return Ok(());
            }
            '3' => {
                tui::run_tui(cfg)?;
                return Ok(());
            }
            '4' => {
                run_benchmark_flow(&folder);
                return Ok(());
            }
            '5' => {
                if let Some(new_folder) = prompt_folder_path("Paste another folder path", None)? {
                    folder = new_folder;
                    continue;
                }
                return Ok(());
            }
            '0' | 'q' | 'Q' => {
                println!("\n  {}\n", style("Bye! Stay clutter-free ✨").cyan());
                std::process::exit(0);
            }
            _ => return Ok(()),
        }
    }
}

fn run_benchmark_flow(folder: &Path) {
    let cfg = ScanConfig::new(folder);
    match run_with_spinner(
        "Running 7 read-only benchmark passes (zero files modified)...",
        || benchmark_folder(&cfg, 7),
    ) {
        Ok(rep) => render_benchmark_card(&rep),
        Err(e) => println!("\n  {} {e}", style("✖ Benchmark error:").red().bold()),
    }
}

fn prompt_menu_key(term: &Term, prompt: &str) -> io::Result<char> {
    print!("{}", style(prompt).cyan().bold());
    io::stdout().flush()?;

    if term.is_term() {
        loop {
            match term.read_key()? {
                Key::Char(c) => {
                    println!("{c}");
                    return Ok(c);
                }
                Key::Enter => {
                    println!();
                    return Ok('\n');
                }
                Key::Escape => {
                    println!("Esc");
                    return Ok('\x1b');
                }
                _ => continue,
            }
        }
    } else {
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        Ok(buf.trim().chars().next().unwrap_or('0'))
    }
}

fn prompt_folder_path(label: &str, default_path: Option<PathBuf>) -> io::Result<Option<PathBuf>> {
    println!();
    if let Some(def) = &default_path {
        println!(
            "  {} {} {}",
            style("▸").cyan().bold(),
            style(label).white().bold(),
            style(format!(
                "(Press Enter for '{}', or empty to cancel)",
                def.display()
            ))
            .dim()
        );
    } else {
        println!(
            "  {} {} {}",
            style("▸").cyan().bold(),
            style(label).white().bold(),
            style("(Ctrl+V / Right-Click paste or drag folder here, then press Enter)").dim()
        );
    }

    print!("    {} ", style("Path >").green().bold());
    io::stdout().flush()?;

    let mut raw = String::new();
    io::stdin().read_line(&mut raw)?;

    let cleaned = clean_pasted_path(&raw);
    if cleaned.is_empty() {
        return Ok(default_path);
    }

    let p = PathBuf::from(&cleaned);
    if !p.exists() || !p.is_dir() {
        println!(
            "  {} Folder not found: '{}'",
            style("✖").red().bold(),
            p.display()
        );
        return Ok(None);
    }

    Ok(Some(p))
}

pub fn clean_pasted_path(raw: &str) -> String {
    let mut s = raw.trim();

    if let Some(rest) = s.strip_prefix('&') {
        s = rest.trim();
    }

    s = s.trim_matches('"').trim_matches('\'').trim();

    if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
        if let Some(home) = home_dir() {
            let suffix = s[1..].trim_start_matches(['/', '\\']);
            if suffix.is_empty() {
                return home.to_string_lossy().into_owned();
            }
            return home.join(suffix).to_string_lossy().into_owned();
        }
    }

    if let Some(rest) = s.strip_prefix("$HOME") {
        if let Some(home) = home_dir() {
            let suffix = rest.trim_start_matches(['/', '\\']);
            if suffix.is_empty() {
                return home.to_string_lossy().into_owned();
            }
            return home.join(suffix).to_string_lossy().into_owned();
        }
    }

    s.to_string()
}

fn home_dir() -> Option<PathBuf> {
    for k in ["USERPROFILE", "HOME"] {
        if let Ok(v) = std::env::var(k) {
            if !v.trim().is_empty() {
                return Some(PathBuf::from(v));
            }
        }
    }
    None
}
