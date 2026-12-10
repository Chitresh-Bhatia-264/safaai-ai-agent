use std::collections::HashSet;
use std::io::{self, Stdout};
use std::path::Path;
use std::time::Duration;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap},
    Frame, Terminal,
};
use safaai_core::{
    build_cleanup_plan, execute_plan, format_bytes, undo_run, ActionKind, CleanupPlan,
    ExecutionOptions, Journal, JournalRunSummary, PlannedAction, QuarantineStrategy, ScanConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    SmartTree = 0,
    Duplicates = 1,
    StaleInstallers = 2,
    AllActions = 3,
    JournalHistory = 4,
}

impl ActiveTab {
    const ALL: [ActiveTab; 5] = [
        ActiveTab::SmartTree,
        ActiveTab::Duplicates,
        ActiveTab::StaleInstallers,
        ActiveTab::AllActions,
        ActiveTab::JournalHistory,
    ];

    fn next(self) -> Self {
        let idx = (self as usize + 1) % Self::ALL.len();
        Self::ALL[idx]
    }

    fn prev(self) -> Self {
        let idx = (self as usize + Self::ALL.len() - 1) % Self::ALL.len();
        Self::ALL[idx]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ModalState {
    None,
    ConfirmApply,
    ConfirmUndo { run_id: Option<String> },
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Terminal<CrosstermBackend<Stdout>>> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        Terminal::new(backend)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub struct TuiApp {
    config: ScanConfig,
    plan: CleanupPlan,
    disabled_seqs: HashSet<usize>,
    journal_runs: Vec<JournalRunSummary>,
    tab: ActiveTab,
    tree_state: ListState,
    dup_state: ListState,
    stale_state: ListState,
    all_state: ListState,
    history_state: ListState,
    modal: ModalState,
    banner: Option<(String, Color)>,
    retention_days: u64,
}

impl TuiApp {
    pub fn load(config: ScanConfig) -> safaai_core::Result<Self> {
        let retention_days = config.quarantine_retention_days;
        let plan = build_cleanup_plan(&config)?;
        let journal_runs = load_runs(&plan.target_root);

        let mut app = Self {
            config,
            plan,
            disabled_seqs: HashSet::new(),
            journal_runs,
            tab: ActiveTab::SmartTree,
            tree_state: ListState::default(),
            dup_state: ListState::default(),
            stale_state: ListState::default(),
            all_state: ListState::default(),
            history_state: ListState::default(),
            modal: ModalState::None,
            banner: Some((
                "Safe Dry-Run Preview — toggle items with [Space], press [a] to Apply, [u] to Undo."
                    .to_string(),
                Color::Cyan,
            )),
            retention_days,
        };
        app.reset_selections();
        Ok(app)
    }

    fn reset_selections(&mut self) {
        self.tree_state
            .select((!self.plan.categories.is_empty()).then_some(0));
        self.dup_state
            .select((!self.plan.duplicate_groups.is_empty()).then_some(0));
        let stale_len = self.stale_actions().len();
        self.stale_state.select((stale_len > 0).then_some(0));
        self.all_state
            .select((!self.plan.actions.is_empty()).then_some(0));
        self.history_state
            .select((!self.journal_runs.is_empty()).then_some(0));
    }

    fn rescan(&mut self) {
        match build_cleanup_plan(&self.config) {
            Ok(new_plan) => {
                self.journal_runs = load_runs(&new_plan.target_root);
                self.plan = new_plan;
                self.disabled_seqs.clear();
                self.reset_selections();
            }
            Err(e) => {
                self.banner = Some((format!("Rescan error: {e}"), Color::Red));
            }
        }
    }

    fn stale_actions(&self) -> Vec<&PlannedAction> {
        self.plan
            .actions
            .iter()
            .filter(|a| {
                matches!(
                    a.kind,
                    ActionKind::QuarantineExtractedArchive { .. }
                        | ActionKind::QuarantineSupersededVersion { .. }
                        | ActionKind::QuarantineStaleInstaller { .. }
                        | ActionKind::CleanRebuildableCache { .. }
                )
            })
            .collect()
    }

    fn selected_metrics(&self) -> (usize, u64, usize) {
        let mut count = 0usize;
        let mut bytes_saaf = 0u64;
        let mut organized = 0usize;

        for act in &self.plan.actions {
            if self.disabled_seqs.contains(&act.seq) {
                continue;
            }
            count += 1;
            match &act.kind {
                ActionKind::QuarantineDuplicate { .. }
                | ActionKind::QuarantineExtractedArchive { .. }
                | ActionKind::QuarantineSupersededVersion { .. }
                | ActionKind::QuarantineStaleInstaller { .. }
                | ActionKind::CleanRebuildableCache { .. } => {
                    bytes_saaf += act.file_size;
                }
                ActionKind::CompressLossless {
                    category,
                    savings_bytes,
                    ..
                } => {
                    bytes_saaf += *savings_bytes;
                    if category.is_some() {
                        organized += 1;
                    }
                }
                ActionKind::OrganizeIntoGroup { .. } => {
                    organized += 1;
                }
            }
        }
        (count, bytes_saaf, organized)
    }

    fn move_cursor(&mut self, delta: isize) {
        let stale_len = self.stale_actions().len();
        let (state, len) = match self.tab {
            ActiveTab::SmartTree => (&mut self.tree_state, self.plan.categories.len()),
            ActiveTab::Duplicates => (&mut self.dup_state, self.plan.duplicate_groups.len()),
            ActiveTab::StaleInstallers => (&mut self.stale_state, stale_len),
            ActiveTab::AllActions => (&mut self.all_state, self.plan.actions.len()),
            ActiveTab::JournalHistory => (&mut self.history_state, self.journal_runs.len()),
        };

        if len == 0 {
            state.select(None);
            return;
        }

        let cur = state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        state.select(Some(next));
    }

    fn toggle_current_item(&mut self) {
        match self.tab {
            ActiveTab::SmartTree => {
                let Some(idx) = self.tree_state.selected() else {
                    return;
                };
                let Some(cat) = self.plan.categories.get(idx) else {
                    return;
                };
                let seqs: Vec<usize> = self
                    .plan
                    .actions
                    .iter()
                    .filter_map(|a| match &a.kind {
                        ActionKind::OrganizeIntoGroup { category } if category == &cat.category => {
                            Some(a.seq)
                        }
                        _ => None,
                    })
                    .collect();
                toggle_seq_set(&mut self.disabled_seqs, &seqs);
            }
            ActiveTab::Duplicates => {
                let Some(idx) = self.dup_state.selected() else {
                    return;
                };
                let Some(grp) = self.plan.duplicate_groups.get(idx) else {
                    return;
                };
                let dup_paths: HashSet<&Path> =
                    grp.duplicates.iter().map(|d| d.path.as_path()).collect();
                let seqs: Vec<usize> = self
                    .plan
                    .actions
                    .iter()
                    .filter(|a| dup_paths.contains(a.source_path.as_path()))
                    .map(|a| a.seq)
                    .collect();
                toggle_seq_set(&mut self.disabled_seqs, &seqs);
            }
            ActiveTab::StaleInstallers => {
                let Some(idx) = self.stale_state.selected() else {
                    return;
                };
                let seq_opt = self.stale_actions().get(idx).map(|a| a.seq);
                if let Some(seq) = seq_opt {
                    toggle_seq_set(&mut self.disabled_seqs, &[seq]);
                }
            }
            ActiveTab::AllActions => {
                let Some(idx) = self.all_state.selected() else {
                    return;
                };
                if let Some(act) = self.plan.actions.get(idx) {
                    let seq = act.seq;
                    toggle_seq_set(&mut self.disabled_seqs, &[seq]);
                }
            }
            ActiveTab::JournalHistory => {}
        }
    }

    fn toggle_all(&mut self) {
        if self.disabled_seqs.len() == self.plan.actions.len() {
            self.disabled_seqs.clear();
        } else {
            self.disabled_seqs = self.plan.actions.iter().map(|a| a.seq).collect();
        }
    }

    fn perform_apply(&mut self) {
        let mut filtered = self.plan.clone();
        filtered
            .actions
            .retain(|a| !self.disabled_seqs.contains(&a.seq));

        if filtered.actions.is_empty() {
            self.banner = Some((
                "Nothing selected to apply — toggle items on with [Space].".to_string(),
                Color::Yellow,
            ));
            return;
        }

        let opts = ExecutionOptions {
            dry_run: false,
            retention_days: self.retention_days,
            verify_hashes_before_move: false,
            quarantine_strategy: QuarantineStrategy::SmartAuto,
        };

        match execute_plan(&filtered, &opts) {
            Ok(report) => {
                let before_b = report.before_storage.active_bytes;
                let after_b = report.after_storage.active_bytes;
                let pct = if before_b == 0 {
                    0.0
                } else {
                    (before_b.saturating_sub(after_b) as f64 / before_b as f64) * 100.0
                };
                let msg = format!(
                    "✓ COMPLETE: {} -> {} (-{} | {:.2}% ↓) • {} organized [Press 'u' to Undo]",
                    format_bytes(before_b),
                    format_bytes(after_b),
                    format_bytes(report.bytes_cleaned),
                    pct,
                    report.files_organized,
                );
                self.rescan();
                self.banner = Some((msg, Color::Green));
            }
            Err(e) => {
                self.banner = Some((format!("Apply error: {e}"), Color::Red));
            }
        }
    }

    fn perform_undo(&mut self, run_id: Option<&str>) {
        match undo_run(&self.plan.target_root, run_id) {
            Ok(report) => {
                let msg = format!(
                    "↺ UNDO COMPLETE: Restored {} files ({}) from run {}",
                    report.operations_restored,
                    format_bytes(report.bytes_restored),
                    report.run_id
                );
                self.rescan();
                self.banner = Some((msg, Color::Cyan));
            }
            Err(e) => {
                self.banner = Some((format!("Undo note: {e}"), Color::Yellow));
            }
        }
    }
}

fn toggle_seq_set(disabled: &mut HashSet<usize>, seqs: &[usize]) {
    if seqs.is_empty() {
        return;
    }
    let all_disabled = seqs.iter().all(|s| disabled.contains(s));
    if all_disabled {
        for s in seqs {
            disabled.remove(s);
        }
    } else {
        for &s in seqs {
            disabled.insert(s);
        }
    }
}

fn load_runs(root: &Path) -> Vec<JournalRunSummary> {
    Journal::open_existing(root)
        .and_then(|j| j.list_runs())
        .unwrap_or_default()
}

pub fn run_tui(config: ScanConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut app = TuiApp::load(config)?;
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;

    loop {
        terminal.draw(|f| draw_ui(f, &mut app))?;

        if !event::poll(Duration::from_millis(120))? {
            continue;
        }

        let Event::Key(key) = event::read()? else {
            continue;
        };

        // Essential on Windows: ignore KeyEventKind::Release / Repeat duplicates!
        if key.kind != KeyEventKind::Press {
            continue;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            break;
        }

        // Handle active confirmation modals first
        match app.modal.clone() {
            ModalState::ConfirmApply => {
                match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                        app.modal = ModalState::None;
                        app.perform_apply();
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        app.modal = ModalState::None;
                    }
                    _ => {}
                }
                continue;
            }
            ModalState::ConfirmUndo { run_id } => {
                match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                        app.modal = ModalState::None;
                        app.perform_undo(run_id.as_deref());
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        app.modal = ModalState::None;
                    }
                    _ => {}
                }
                continue;
            }
            ModalState::None => {}
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => app.tab = app.tab.next(),
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => app.tab = app.tab.prev(),
            KeyCode::Char('1') => app.tab = ActiveTab::SmartTree,
            KeyCode::Char('2') => app.tab = ActiveTab::Duplicates,
            KeyCode::Char('3') => app.tab = ActiveTab::StaleInstallers,
            KeyCode::Char('4') => app.tab = ActiveTab::AllActions,
            KeyCode::Char('5') => app.tab = ActiveTab::JournalHistory,
            KeyCode::Down | KeyCode::Char('j') => app.move_cursor(1),
            KeyCode::Up | KeyCode::Char('k') => app.move_cursor(-1),
            KeyCode::Char(' ') => app.toggle_current_item(),
            KeyCode::Char('x') => app.toggle_all(),
            KeyCode::Char('r') => {
                app.rescan();
                app.banner = Some(("Folder rescanned cleanly.".to_string(), Color::Cyan));
            }
            KeyCode::Char('a') => {
                let (sel_count, _, _) = app.selected_metrics();
                if sel_count == 0 {
                    app.banner = Some((
                        "No planned actions to apply right now.".to_string(),
                        Color::Yellow,
                    ));
                } else {
                    app.modal = ModalState::ConfirmApply;
                }
            }
            KeyCode::Char('u') => {
                let chosen_run = if app.tab == ActiveTab::JournalHistory {
                    app.history_state
                        .selected()
                        .and_then(|idx| app.journal_runs.get(idx))
                        .filter(|r| r.status == "applied")
                        .map(|r| r.run_id.clone())
                } else {
                    None
                };
                app.modal = ModalState::ConfirmUndo { run_id: chosen_run };
            }
            _ => {}
        }
    }

    Ok(())
}

fn draw_ui(f: &mut Frame, app: &mut TuiApp) {
    let root_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Hero header
            Constraint::Length(3), // Navigation tabs
            Constraint::Min(10),   // Main workspace
            Constraint::Length(3), // Status + hotkey bar
        ])
        .split(f.area());

    draw_hero(f, root_chunks[0], app);
    draw_tabs(f, root_chunks[1], app);

    match app.tab {
        ActiveTab::SmartTree => draw_smart_tree_tab(f, root_chunks[2], app),
        ActiveTab::Duplicates => draw_duplicates_tab(f, root_chunks[2], app),
        ActiveTab::StaleInstallers => draw_stale_tab(f, root_chunks[2], app),
        ActiveTab::AllActions => draw_all_actions_tab(f, root_chunks[2], app),
        ActiveTab::JournalHistory => draw_history_tab(f, root_chunks[2], app),
    }

    draw_footer(f, root_chunks[3], app);

    match &app.modal {
        ModalState::None => {}
        ModalState::ConfirmApply => draw_apply_modal(f, app),
        ModalState::ConfirmUndo { run_id } => draw_undo_modal(f, app, run_id.as_deref()),
    }
}

fn draw_hero(f: &mut Frame, area: Rect, app: &TuiApp) {
    let (sel_count, bytes_saaf, organized) = app.selected_metrics();

    let line1 = Line::from(vec![
        Span::styled(
            " ◆ SAFAAI ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            app.plan.target_root.display().to_string(),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  ({} ms scan)", app.plan.stats.scan_duration_ms),
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    let line2 = Line::from(vec![
        Span::styled("  SAAF: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format_bytes(bytes_saaf),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("   │   ORGANIZE: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("{organized} files"),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("   │   SELECTED: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("{sel_count}/{}", app.plan.actions.len()),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "   │   BLAKE3 I/O SAVED: ",
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(
            format!("{:.1}%", app.plan.stats.io_saved_percent()),
            Style::default().fg(Color::Green),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " 100% Local • 30-Day Quarantine • SQLite WAL Undo ",
            Style::default().fg(Color::Green),
        ));

    let p = Paragraph::new(vec![line1, line2]).block(block);
    f.render_widget(p, area);
}

fn draw_tabs(f: &mut Frame, area: Rect, app: &TuiApp) {
    let titles = [
        format!(" [1] Smart Tree ({}) ", app.plan.categories.len()),
        format!(" [2] Duplicates ({}) ", app.plan.duplicates_count),
        format!(
            " [3] Stale Installers ({}) ",
            app.plan.stale_installers_count
        ),
        format!(" [4] All Moves ({}) ", app.plan.actions.len()),
        format!(" [5] Undo Journal ({}) ", app.journal_runs.len()),
    ];

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .select(app.tab as usize)
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );

    f.render_widget(tabs, area);
}

fn draw_smart_tree_tab(f: &mut Frame, area: Rect, app: &mut TuiApp) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    let items: Vec<ListItem> = if app.plan.categories.is_empty() {
        vec![ListItem::new(Line::styled(
            "  ✓ Root folder is already tidy!",
            Style::default().fg(Color::Green),
        ))]
    } else {
        app.plan
            .categories
            .iter()
            .map(|cat| {
                let enabled_in_cat = app
                    .plan
                    .actions
                    .iter()
                    .filter(|a| {
                        !app.disabled_seqs.contains(&a.seq)
                            && matches!(&a.kind, ActionKind::OrganizeIntoGroup { category } if category == &cat.category)
                    })
                    .count();

                let check = if enabled_in_cat == cat.file_count {
                    Span::styled("[✓] ", Style::default().fg(Color::Green))
                } else if enabled_in_cat == 0 {
                    Span::styled("[ ] ", Style::default().fg(Color::DarkGray))
                } else {
                    Span::styled("[~] ", Style::default().fg(Color::Yellow))
                };

                ListItem::new(Line::from(vec![
                    check,
                    Span::styled(
                        format!("▸ {:<24}", format!("{}/", cat.category)),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:>3} files ", cat.file_count),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(
                        format!("({})", format_bytes(cat.total_bytes)),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]))
            })
            .collect()
    };

    let left_list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Clean Folder Tree ([Space] toggle group) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 48, 68))
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(left_list, panes[0], &mut app.tree_state);

    // Right pane: files inside selected category
    let mut right_lines: Vec<Line> = Vec::new();
    if let Some(sel) = app.tree_state.selected() {
        if let Some(cat) = app.plan.categories.get(sel) {
            right_lines.push(Line::from(vec![Span::styled(
                format!(
                    "Destination: {}\\{}\\",
                    app.plan.target_root.display(),
                    cat.category
                ),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )]));
            right_lines.push(Line::raw(""));

            for act in &app.plan.actions {
                if let ActionKind::OrganizeIntoGroup { category } = &act.kind {
                    if category == &cat.category {
                        let on = !app.disabled_seqs.contains(&act.seq);
                        let fname = act
                            .source_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file");
                        right_lines.push(Line::from(vec![
                            Span::styled(
                                if on { "  [✓] " } else { "  [ ] " },
                                Style::default().fg(if on {
                                    Color::Green
                                } else {
                                    Color::DarkGray
                                }),
                            ),
                            Span::styled(
                                format!("{:<36} ", fname),
                                Style::default().fg(if on {
                                    Color::White
                                } else {
                                    Color::DarkGray
                                }),
                            ),
                            Span::styled(
                                format!("{:>9}  ", format_bytes(act.file_size)),
                                Style::default().fg(Color::Yellow),
                            ),
                            Span::styled(&act.reason, Style::default().fg(Color::DarkGray)),
                        ]));
                    }
                }
            }
        }
    } else {
        right_lines.push(Line::styled(
            "  No loose ungrouped files in root directory.",
            Style::default().fg(Color::DarkGray),
        ));
    }

    let right = Paragraph::new(right_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Files in Selected Folder "),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(right, panes[1]);
}

fn draw_duplicates_tab(f: &mut Frame, area: Rect, app: &mut TuiApp) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let items: Vec<ListItem> = if app.plan.duplicate_groups.is_empty() {
        vec![ListItem::new(Line::styled(
            "  ✓ Zero exact duplicates found.",
            Style::default().fg(Color::Green),
        ))]
    } else {
        app.plan
            .duplicate_groups
            .iter()
            .map(|grp| {
                let dup_paths: HashSet<&Path> =
                    grp.duplicates.iter().map(|d| d.path.as_path()).collect();
                let enabled = app.plan.actions.iter().any(|a| {
                    !app.disabled_seqs.contains(&a.seq)
                        && dup_paths.contains(a.source_path.as_path())
                });

                ListItem::new(Line::from(vec![
                    Span::styled(
                        if enabled { "[✓] " } else { "[ ] " },
                        Style::default().fg(if enabled {
                            Color::Green
                        } else {
                            Color::DarkGray
                        }),
                    ),
                    Span::styled(
                        format!("{:<28} ", grp.keeper.file_name),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("+{}", format_bytes(grp.reclaimable_bytes)),
                        Style::default().fg(Color::Yellow),
                    ),
                ]))
            })
            .collect()
    };

    let left = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" BLAKE3 Duplicate Clusters ([Space] toggle) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 48, 68))
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(left, panes[0], &mut app.dup_state);

    let mut details = Vec::new();
    if let Some(sel) = app.dup_state.selected() {
        if let Some(grp) = app.plan.duplicate_groups.get(sel) {
            details.push(Line::from(vec![
                Span::styled("BLAKE3 : ", Style::default().fg(Color::DarkGray)),
                Span::styled(&grp.blake3_hash, Style::default().fg(Color::Cyan)),
            ]));
            details.push(Line::from(vec![
                Span::styled("Size   : ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!(
                        "{} each ({} reclaimable)",
                        format_bytes(grp.file_size),
                        format_bytes(grp.reclaimable_bytes)
                    ),
                    Style::default().fg(Color::Yellow),
                ),
            ]));
            details.push(Line::raw(""));
            details.push(Line::from(vec![
                Span::styled(
                    "  ★ KEEP ORIGINAL : ",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    grp.keeper.rel_path.display().to_string(),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            details.push(Line::raw(""));
            for dup in &grp.duplicates {
                details.push(Line::from(vec![
                    Span::styled("  ↳ QUARANTINE    : ", Style::default().fg(Color::Yellow)),
                    Span::styled(
                        dup.rel_path.display().to_string(),
                        Style::default().fg(Color::Gray),
                    ),
                ]));
            }
        }
    }

    let right = Paragraph::new(details)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Cryptographic Match Details "),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(right, panes[1]);
}

fn draw_stale_tab(f: &mut Frame, area: Rect, app: &mut TuiApp) {
    let stale: Vec<PlannedAction> = app.stale_actions().into_iter().cloned().collect();
    let items: Vec<ListItem> = if stale.is_empty() {
        vec![ListItem::new(Line::styled(
            "  ✓ Zero stale installers or old archives found.",
            Style::default().fg(Color::Green),
        ))]
    } else {
        stale
            .iter()
            .map(|act| {
                let on = !app.disabled_seqs.contains(&act.seq);
                let rel = act
                    .source_path
                    .strip_prefix(&app.plan.target_root)
                    .unwrap_or(&act.source_path)
                    .display()
                    .to_string();
                ListItem::new(Line::from(vec![
                    Span::styled(
                        if on { " [✓] " } else { " [ ] " },
                        Style::default().fg(if on { Color::Green } else { Color::DarkGray }),
                    ),
                    Span::styled(
                        format!("{:<44} ", rel),
                        Style::default().fg(if on { Color::White } else { Color::DarkGray }),
                    ),
                    Span::styled(
                        format!("{:>10}   ", format_bytes(act.file_size)),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(act.reason.clone(), Style::default().fg(Color::DarkGray)),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Stale Installers & Old Archives -> 30-Day Quarantine ([Space] toggle) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 48, 68))
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(list, area, &mut app.stale_state);
}

fn draw_all_actions_tab(f: &mut Frame, area: Rect, app: &mut TuiApp) {
    let items: Vec<ListItem> = if app.plan.actions.is_empty() {
        vec![ListItem::new(Line::styled(
            "  ✓ Nothing left to clean — folder is spotless!",
            Style::default().fg(Color::Green),
        ))]
    } else {
        app.plan
            .actions
            .iter()
            .map(|act| {
                let on = !app.disabled_seqs.contains(&act.seq);
                let (tag, tag_color) = match &act.kind {
                    ActionKind::QuarantineDuplicate { .. } => ("DUP", Color::Yellow),
                    ActionKind::QuarantineExtractedArchive { .. } => ("TWN", Color::Magenta),
                    ActionKind::QuarantineSupersededVersion { .. } => ("VER", Color::LightBlue),
                    ActionKind::QuarantineStaleInstaller { .. } => ("OLD", Color::Magenta),
                    ActionKind::CleanRebuildableCache { .. } => ("CAC", Color::Green),
                    ActionKind::CompressLossless { .. } => ("ZIP", Color::LightGreen),
                    ActionKind::OrganizeIntoGroup { .. } => ("GRP", Color::Cyan),
                };
                let src = act
                    .source_path
                    .strip_prefix(&app.plan.target_root)
                    .unwrap_or(&act.source_path)
                    .display()
                    .to_string();
                let dst = act
                    .proposed_dest_path
                    .strip_prefix(&app.plan.target_root)
                    .unwrap_or(&act.proposed_dest_path)
                    .display()
                    .to_string();

                ListItem::new(Line::from(vec![
                    Span::styled(
                        if on { " [✓] " } else { " [ ] " },
                        Style::default().fg(if on { Color::Green } else { Color::DarkGray }),
                    ),
                    Span::styled(
                        format!("[{tag}] "),
                        Style::default().fg(tag_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:<30} -> ", src),
                        Style::default().fg(if on { Color::White } else { Color::DarkGray }),
                    ),
                    Span::styled(format!("{:<34} ", dst), Style::default().fg(Color::Cyan)),
                    Span::styled(
                        format!("({})", format_bytes(act.file_size)),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Full Planned Move Checklist ([Space] toggle item • [x] toggle all) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 48, 68))
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(list, area, &mut app.all_state);
}

fn draw_history_tab(f: &mut Frame, area: Rect, app: &mut TuiApp) {
    let items: Vec<ListItem> = if app.journal_runs.is_empty() {
        vec![ListItem::new(Line::styled(
            "  No runs recorded in SQLite journal yet. Press [a] to apply a plan.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        app.journal_runs
            .iter()
            .map(|r| {
                let (badge, col) = match r.status.as_str() {
                    "applied" => ("● APPLIED", Color::Green),
                    "undone" => ("↺ UNDONE ", Color::Cyan),
                    _ => ("▪ OTHER  ", Color::DarkGray),
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("  {:<26} ", r.run_id),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{badge:<12} "),
                        Style::default().fg(col).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:>10} saaf   ", format_bytes(r.bytes_cleaned)),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(
                        format!("{:>4} files   ", r.files_affected),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(
                        format!("quarantine until {}", r.expires_at.format("%Y-%m-%d")),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" SQLite WAL Undo Journal (Select an APPLIED run and press [u] to Undo) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 48, 68))
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(list, area, &mut app.history_state);
}

fn draw_footer(f: &mut Frame, area: Rect, app: &TuiApp) {
    let status_line = if let Some((msg, col)) = &app.banner {
        Line::styled(format!(" {msg}"), Style::default().fg(*col))
    } else {
        Line::raw("")
    };

    let keys_line = Line::from(vec![
        Span::styled(
            " [Tab/1-5]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" View  "),
        Span::styled(
            "[↑/↓ j/k]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Move  "),
        Span::styled(
            "[Space]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Toggle  "),
        Span::styled(
            "[a]",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Apply Plan  "),
        Span::styled(
            "[u]",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" 1-Key Undo  "),
        Span::styled(
            "[r]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Rescan  "),
        Span::styled(
            "[q]",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Quit"),
    ]);

    let p = Paragraph::new(vec![status_line, keys_line]).block(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    f.render_widget(p, area);
}

fn draw_apply_modal(f: &mut Frame, app: &TuiApp) {
    let area = centered_rect(64, 11, f.area());
    f.render_widget(Clear, area);

    let (sel_count, bytes_saaf, organized) = app.selected_metrics();
    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("  Ready to execute ", Style::default().fg(Color::White)),
            Span::styled(
                format!("{sel_count} moves"),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" (", Style::default().fg(Color::White)),
            Span::styled(
                format!("{} saaf", format_bytes(bytes_saaf)),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(", {organized} organize)?"),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::raw(""),
        Line::styled(
            "  ✓ Zero permanent deletes: items move to .safaai_quarantine for 30 days.",
            Style::default().fg(Color::Green),
        ),
        Line::styled(
            "  ✓ Every move is logged to SQLite WAL for instant 1-Key Undo [u].",
            Style::default().fg(Color::Green),
        ),
        Line::raw(""),
        Line::from(vec![
            Span::styled(
                "    [Enter / y] Confirm & Apply    ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("    "),
            Span::styled(
                " [Esc / n] Cancel ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
        ]),
    ];

    let modal = Paragraph::new(lines).alignment(Alignment::Left).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green))
            .title(Span::styled(
                " Confirm Safaai Apply ",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )),
    );
    f.render_widget(modal, area);
}

fn draw_undo_modal(f: &mut Frame, _app: &TuiApp, run_id: Option<&str>) {
    let area = centered_rect(60, 9, f.area());
    f.render_widget(Clear, area);

    let target_label = run_id.unwrap_or("latest applied run");
    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled(
                "  Restore all files from ",
                Style::default().fg(Color::White),
            ),
            Span::styled(
                target_label,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("?", Style::default().fg(Color::White)),
        ]),
        Line::styled(
            "  ✓ New files at original paths are never overwritten.",
            Style::default().fg(Color::Green),
        ),
        Line::raw(""),
        Line::from(vec![
            Span::styled(
                "    [Enter / y] Undo & Restore    ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("    "),
            Span::styled(
                " [Esc / n] Cancel ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
        ]),
    ];

    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan))
            .title(Span::styled(
                " Confirm 1-Key Undo ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
    );
    f.render_widget(modal, area);
}

fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width.saturating_sub(2));
    let h = height.min(r.height.saturating_sub(2));
    let x = r.x + (r.width.saturating_sub(w)) / 2;
    let y = r.y + (r.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
