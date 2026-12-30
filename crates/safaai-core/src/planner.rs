use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{Datelike, TimeZone, Utc};
use rayon::prelude::*;

use crate::compressor::{
    detect_extracted_archive_twin, probe_lossless_compressibility, query_volume_profile,
};
use crate::content_ai::peek_document_category;
use crate::error::Result;
use crate::hasher::find_exact_duplicates_detailed;
use crate::journal::Journal;
use crate::models::{
    ActionKind, CategorySummary, CleanupPlan, PlannedAction, ScanConfig, ScannedFile,
};
use crate::safety::{disambiguate_destination, path_key};
use crate::scanner::scan_directory;

const INSTALLER_EXTS: &[&str] = &[
    "exe", "msi", "msp", "dmg", "pkg", "deb", "rpm", "appimage", "apk", "vsix",
];

const ARCHIVE_EXTS: &[&str] = &["zip", "rar", "7z", "tar", "gz", "tgz", "xz", "bz2", "iso"];

const VERSION_NOISE_TOKENS: &[&str] = &[
    "setup",
    "installer",
    "install",
    "full",
    "x64",
    "x86",
    "amd64",
    "arm64",
    "aarch64",
    "win64",
    "win32",
    "windows",
    "macos",
    "darwin",
    "linux",
    "copy",
    "of",
    "final",
    "latest",
];

/// Scans `config.root` and builds a complete, safe, deterministic `CleanupPlan` without modifying disk.
/// Enforces this machine's IT policy (`policy.toml`), if one is installed.
pub fn build_cleanup_plan(config: &ScanConfig) -> Result<CleanupPlan> {
    build_cleanup_plan_with_policy(config, &crate::policy::EffectivePolicy::system()?)
}

/// Like [`build_cleanup_plan`] with an explicit policy (tests, tooling).
pub fn build_cleanup_plan_with_policy(
    config: &ScanConfig,
    policy: &crate::policy::EffectivePolicy,
) -> Result<CleanupPlan> {
    policy.check_root(&config.root)?;
    let mut plan = build_cleanup_plan_unpoliced(config)?;
    policy.filter_plan(&mut plan)?;
    Ok(plan)
}

fn build_cleanup_plan_unpoliced(config: &ScanConfig) -> Result<CleanupPlan> {
    let started = Instant::now();

    let t_walk = Instant::now();
    let mut raw = scan_directory(config)?;
    let walk_ms = t_walk.elapsed().as_secs_f64() * 1000.0;

    let t_dedupe = Instant::now();
    let dedupe = find_exact_duplicates_detailed(&raw.files);
    let dedupe_ms = t_dedupe.elapsed().as_secs_f64() * 1000.0;
    let duplicate_groups = dedupe.groups;
    let bytes_read_for_hashing = dedupe.bytes_read;

    let now = Utc::now();
    let now_secs = now.timestamp();
    let stale_cutoff_secs = (config.stale_installer_days as i64).saturating_mul(86_400);

    let preview_quarantine_dir = Journal::quarantine_root_for(&raw.root)
        .join("runs")
        .join("<run_id>");
    let vol_profile = query_volume_profile(&raw.root);

    let mut handled_paths: HashSet<String> = HashSet::new();
    let mut reserved_destinations: HashSet<String> = HashSet::new();
    let mut actions: Vec<PlannedAction> = Vec::new();
    let mut seq = 1usize;

    let mut duplicate_bytes_reclaimable = 0u64;
    let mut duplicates_count = 0usize;

    // [Engine 1] Exact cryptographic BLAKE3 duplicates
    for group in &duplicate_groups {
        for dup in &group.duplicates {
            handled_paths.insert(path_key(&dup.path));
            let proposed_dest_path =
                preview_quarantine_dir.join(format!("{seq:05}__{}", dup.file_name));

            actions.push(PlannedAction {
                seq,
                source_path: dup.path.clone(),
                proposed_dest_path,
                file_size: dup.size,
                modified_unix_secs: dup.modified_unix_secs,
                blake3_hash: Some(group.blake3_hash.clone()),
                kind: ActionKind::QuarantineDuplicate {
                    keeper_path: group.keeper.path.clone(),
                },
                reason: format!(
                    "Exact BLAKE3 duplicate of '{}'",
                    group.keeper.rel_path.display()
                ),
            });

            duplicate_bytes_reclaimable += dup.size;
            duplicates_count += 1;
            seq += 1;
        }
    }

    // [Engine 2] Parallel Already-Extracted Archive Twin Detector (`.zip` sitting next to its extracted folder!)
    let mut extracted_archive_bytes_reclaimable = 0u64;
    let mut extracted_archives_count = 0usize;

    let t_archive = Instant::now();
    let zip_candidates: Vec<&ScannedFile> = raw
        .files
        .iter()
        .filter(|file| {
            file.depth == 1
                && file.extension == "zip"
                && !handled_paths.contains(&path_key(&file.path))
        })
        .collect();

    let detected_twins: Vec<(&ScannedFile, PathBuf)> = zip_candidates
        .par_iter()
        .filter_map(|file| detect_extracted_archive_twin(&file.path).map(|dir| (*file, dir)))
        .collect();
    let archive_twin_ms = t_archive.elapsed().as_secs_f64() * 1000.0;

    for (file, extracted_dir) in detected_twins {
        handled_paths.insert(path_key(&file.path));
        let rel_dir = extracted_dir
            .strip_prefix(&raw.root)
            .unwrap_or(&extracted_dir);
        let proposed_dest_path =
            preview_quarantine_dir.join(format!("{seq:05}__{}", file.file_name));

        actions.push(PlannedAction {
            seq,
            source_path: file.path.clone(),
            proposed_dest_path,
            file_size: file.size,
            modified_unix_secs: file.modified_unix_secs,
            blake3_hash: None,
            kind: ActionKind::QuarantineExtractedArchive {
                extracted_dir: extracted_dir.clone(),
            },
            reason: format!(
                "Already extracted into '{}/' (redundant .zip twin)",
                rel_dir.display()
            ),
        });

        extracted_archive_bytes_reclaimable += file.size;
        extracted_archives_count += 1;
        seq += 1;
    }

    // [Engine 3] Superseded Software & Installer Version-Chain Detector
    //            (e.g. `Antigravity-x64.exe`, `Antigravity-x64 (1).exe`, `App-1.1.msi` vs `App-1.2.msi`
    //             even when downloaded recently < 30 days!)
    let mut superseded_version_bytes_reclaimable = 0u64;
    let mut superseded_versions_count = 0usize;

    let mut installer_families: BTreeMap<(String, String), Vec<&ScannedFile>> = BTreeMap::new();
    for file in &raw.files {
        if file.depth != 1 || !INSTALLER_EXTS.contains(&file.extension.as_str()) {
            continue;
        }
        if handled_paths.contains(&path_key(&file.path)) {
            continue;
        }
        if let Some(app_family) = canonical_installer_family(&file.file_name) {
            installer_families
                .entry((file.extension.clone(), app_family))
                .or_default()
                .push(file);
        }
    }

    for ((_, family_name), mut members) in installer_families {
        if members.len() < 2 {
            continue;
        }
        // Keep newest build (`modified_unix_secs DESC`, tiebreak by path); quarantine older superseded builds
        members.sort_by(|a, b| {
            b.modified_unix_secs
                .cmp(&a.modified_unix_secs)
                .then_with(|| b.rel_path.cmp(&a.rel_path))
        });

        let newest = members[0];
        // Note: only treat as superseded version chain if the newest build is NOT itself stale (> stale_days),
        // because if ALL builds are > 30d old, Engine 4 quarantines all of them cleanly!
        let newest_age_secs = now_secs.saturating_sub(newest.modified_unix_secs);
        if newest.modified_unix_secs > 0 && newest_age_secs >= stale_cutoff_secs {
            continue;
        }

        for older in &members[1..] {
            let key = path_key(&older.path);
            handled_paths.insert(key);
            let proposed_dest_path =
                preview_quarantine_dir.join(format!("{seq:05}__{}", older.file_name));

            actions.push(PlannedAction {
                seq,
                source_path: older.path.clone(),
                proposed_dest_path,
                file_size: older.size,
                modified_unix_secs: older.modified_unix_secs,
                blake3_hash: None,
                kind: ActionKind::QuarantineSupersededVersion {
                    newer_path: newest.path.clone(),
                },
                reason: format!(
                    "Superseded older '{family_name}' installer (newer: '{}')",
                    newest.file_name
                ),
            });

            superseded_version_bytes_reclaimable += older.size;
            superseded_versions_count += 1;
            seq += 1;
        }
    }

    // [Engine 4] Stale Root Installers & Old Archives (`>= stale_installer_days`)
    let mut stale_installer_bytes_reclaimable = 0u64;
    let mut stale_installers_count = 0usize;

    for file in &raw.files {
        if file.depth != 1 {
            continue;
        }
        let key = path_key(&file.path);
        if handled_paths.contains(&key) {
            continue;
        }

        if is_installer_or_archive(&file.extension) && file.modified_unix_secs > 0 {
            let age_secs = now_secs.saturating_sub(file.modified_unix_secs);
            if age_secs >= stale_cutoff_secs {
                let age_days = (age_secs / 86_400) as u64;
                handled_paths.insert(key);

                let proposed_dest_path =
                    preview_quarantine_dir.join(format!("{seq:05}__{}", file.file_name));

                actions.push(PlannedAction {
                    seq,
                    source_path: file.path.clone(),
                    proposed_dest_path,
                    file_size: file.size,
                    modified_unix_secs: file.modified_unix_secs,
                    blake3_hash: None,
                    kind: ActionKind::QuarantineStaleInstaller { age_days },
                    reason: format!(
                        "Stale .{} installer/archive ({} days old >= {}d threshold)",
                        file.extension, age_days, config.stale_installer_days
                    ),
                });

                stale_installer_bytes_reclaimable += file.size;
                stale_installers_count += 1;
                seq += 1;
            }
        }
    }

    // [Engine 5] Rebuildable Dev/Build Cache Radar (`target/`, `node_modules/`, `.next/`, `__pycache__/`)
    let mut rebuildable_cache_bytes_reclaimable = 0u64;
    let mut rebuildable_caches_count = 0usize;

    for cache in &raw.rebuildable_caches {
        let dir_name = cache
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cache");
        let proposed_dest_path = preview_quarantine_dir.join(format!("{seq:05}__{dir_name}"));

        actions.push(PlannedAction {
            seq,
            source_path: cache.path.clone(),
            proposed_dest_path,
            file_size: cache.size,
            modified_unix_secs: cache.modified_unix_secs,
            blake3_hash: None,
            kind: ActionKind::CleanRebuildableCache {
                cache_kind: cache.cache_kind.clone(),
                project_dir: cache.project_dir.clone(),
            },
            reason: cache.cache_kind.clone(),
        });

        rebuildable_cache_bytes_reclaimable += cache.size;
        rebuildable_caches_count += 1;
        seq += 1;
    }

    // [Engine 6] Parallel Lossless Cold-File Compaction + Local Content-Peek Semantic Grouping
    let mut compression_bytes_reclaimable = 0u64;
    let mut compressed_files_count = 0usize;
    let mut category_totals: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut organized_files_count = 0usize;
    let mut content_ai_classified = 0usize;

    let remaining_files: Vec<&ScannedFile> = raw
        .files
        .iter()
        .filter(|f| !handled_paths.contains(&path_key(&f.path)))
        .collect();

    type CompProbe = (u64, u64, bool);
    type CatProbe = (String, String, bool);

    let t_probe = Instant::now();
    let analyzed: Vec<(Option<CompProbe>, Option<CatProbe>)> = remaining_files
        .par_iter()
        .map(|f| {
            let comp = if config.enable_lossless_compression && f.depth <= 3 {
                probe_lossless_compressibility(&f.path, f.size, &f.extension, vol_profile)
            } else {
                None
            };
            let cat = if config.include_grouping && f.depth == 1 {
                classify_loose_file_detailed(f)
            } else {
                None
            };
            (comp, cat)
        })
        .collect();
    let compress_probe_ms = t_probe.elapsed().as_secs_f64() * 1000.0;

    for (file, (comp_opt, cat_detailed)) in remaining_files.into_iter().zip(analyzed) {
        if cat_detailed
            .as_ref()
            .is_some_and(|(_, _, used_ai)| *used_ai)
        {
            content_ai_classified += 1;
        }
        let cat_opt = cat_detailed.map(|(cat, reason, _)| (cat, reason));

        if let Some((est_compressed, savings, transparent_ntfs)) = comp_opt {
            let target_parent = match &cat_opt {
                Some((cat, _)) => raw.root.join(cat),
                None => file.path.parent().unwrap_or(&raw.root).to_path_buf(),
            };

            let proposed_dest = if transparent_ntfs {
                if cat_opt.is_some() {
                    disambiguate_destination(
                        &target_parent.join(&file.file_name),
                        &mut reserved_destinations,
                    )
                } else {
                    file.path.clone()
                }
            } else {
                let zip_name = format!("{}.zip", file.file_name);
                disambiguate_destination(&target_parent.join(zip_name), &mut reserved_destinations)
            };

            let category_name = cat_opt.as_ref().map(|(c, _)| c.clone());
            if let Some(cat) = &category_name {
                let entry = category_totals.entry(cat.clone()).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += file.size;
                organized_files_count += 1;
            }

            let pct = ((savings as f64 / file.size.max(1) as f64) * 100.0).round() as u64;
            let reason = if transparent_ntfs {
                format!("Transparent NTFS LZX compression (~{pct}% smaller on disk • keeps original filename)")
            } else {
                format!("Lossless DEFLATE .zip compaction (~{pct}% smaller on disk • 1-Click Undo)")
            };

            actions.push(PlannedAction {
                seq,
                source_path: file.path.clone(),
                proposed_dest_path: proposed_dest,
                file_size: file.size,
                modified_unix_secs: file.modified_unix_secs,
                blake3_hash: None,
                kind: ActionKind::CompressLossless {
                    category: category_name,
                    estimated_compressed_size: est_compressed,
                    savings_bytes: savings,
                    transparent_ntfs,
                },
                reason,
            });

            compression_bytes_reclaimable += savings;
            compressed_files_count += 1;
            seq += 1;
            continue;
        }

        if let Some((category, reason)) = cat_opt {
            let desired_dest: PathBuf = raw.root.join(&category).join(&file.file_name);
            let safe_dest = disambiguate_destination(&desired_dest, &mut reserved_destinations);

            let entry = category_totals.entry(category.clone()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += file.size;

            actions.push(PlannedAction {
                seq,
                source_path: file.path.clone(),
                proposed_dest_path: safe_dest,
                file_size: file.size,
                modified_unix_secs: file.modified_unix_secs,
                blake3_hash: None,
                kind: ActionKind::OrganizeIntoGroup { category },
                reason,
            });

            organized_files_count += 1;
            seq += 1;
        }
    }

    raw.stats.bytes_read_for_hashing = bytes_read_for_hashing;
    raw.stats.scan_duration_ms = started.elapsed().as_millis();
    raw.stats.walk_ms = walk_ms;
    raw.stats.dedupe_ms = dedupe_ms;
    raw.stats.archive_twin_ms = archive_twin_ms;
    raw.stats.compress_probe_ms = compress_probe_ms;
    raw.stats.stage1_size_candidates = dedupe.stage1_size_candidates;
    raw.stats.stage2_edge_candidates = dedupe.stage2_edge_candidates;
    raw.stats.stage3_full_hashed = dedupe.stage3_full_hashed;
    raw.stats.content_ai_classified = content_ai_classified;

    let mut categories: Vec<CategorySummary> = category_totals
        .into_iter()
        .map(|(category, (file_count, total_bytes))| CategorySummary {
            category,
            file_count,
            total_bytes,
        })
        .collect();
    categories.sort_by(|a, b| {
        b.file_count
            .cmp(&a.file_count)
            .then_with(|| a.category.cmp(&b.category))
    });

    let total_bytes_reclaimable = duplicate_bytes_reclaimable
        .saturating_add(extracted_archive_bytes_reclaimable)
        .saturating_add(superseded_version_bytes_reclaimable)
        .saturating_add(stale_installer_bytes_reclaimable)
        .saturating_add(rebuildable_cache_bytes_reclaimable)
        .saturating_add(compression_bytes_reclaimable);

    Ok(CleanupPlan {
        target_root: raw.root,
        created_at: now,
        stats: raw.stats,
        duplicate_groups,
        categories,
        actions,
        duplicate_bytes_reclaimable,
        extracted_archive_bytes_reclaimable,
        superseded_version_bytes_reclaimable,
        stale_installer_bytes_reclaimable,
        rebuildable_cache_bytes_reclaimable,
        compression_bytes_reclaimable,
        total_bytes_reclaimable,
        duplicates_count,
        extracted_archives_count,
        superseded_versions_count,
        stale_installers_count,
        rebuildable_caches_count,
        compressed_files_count,
        organized_files_count,
    })
}

fn is_installer_or_archive(ext: &str) -> bool {
    INSTALLER_EXTS.contains(&ext) || ARCHIVE_EXTS.contains(&ext)
}

/// Normalizes an installer filename (`Antigravity-x64 (2).exe`, `VSCodeUserSetup-x64-1.89.0.exe`)
/// into its canonical software family (`"antigravity"`, `"vscodeuser"`) to catch version chains.
pub fn canonical_installer_family(file_name: &str) -> Option<String> {
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())?
        .to_ascii_lowercase();

    // Strip trailing `(1)` / `(2)` copy markers first
    let stem_clean = if let Some(no_close) = stem.trim().strip_suffix(')') {
        if let Some((before, inside)) = no_close.rsplit_once('(') {
            if !inside.is_empty() && inside.chars().all(|c| c.is_ascii_digit()) {
                before.trim()
            } else {
                stem.as_str()
            }
        } else {
            stem.as_str()
        }
    } else {
        stem.as_str()
    };

    let mut words = Vec::new();
    for raw_tok in stem_clean.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw_tok.is_empty() {
            continue;
        }
        // Skip pure numbers or `v1` / `v20` version segments
        if raw_tok.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(after_v) = raw_tok.strip_prefix('v') {
            if !after_v.is_empty() && after_v.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
        }
        if VERSION_NOISE_TOKENS.contains(&raw_tok) {
            continue;
        }
        // Strip trailing digits attached to words ONLY if word remains >= 3 letters? Keep alpha part
        let alpha_only: String = raw_tok
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        if alpha_only.len() >= 3 && !VERSION_NOISE_TOKENS.contains(&alpha_only.as_str()) {
            words.push(alpha_only);
        }
    }

    if words.is_empty() {
        return None;
    }
    let joined = words.join("-");
    (joined.len() >= 3).then_some(joined)
}

pub fn classify_loose_file(file: &ScannedFile) -> Option<(String, String)> {
    classify_loose_file_detailed(file).map(|(cat, reason, _)| (cat, reason))
}

fn classify_loose_file_detailed(file: &ScannedFile) -> Option<(String, String, bool)> {
    let ext = file.extension.as_str();
    if ext.is_empty() {
        return None;
    }

    let lower_name = file.file_name.to_ascii_lowercase();
    let tokens = tokenize_filename(&lower_name);

    let is_visual = matches!(
        ext,
        "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif" | "mp4" | "mov"
    );
    if is_visual
        && (lower_name.contains("screenshot")
            || lower_name.contains("screen shot")
            || lower_name.starts_with("scr_")
            || lower_name.starts_with("snip")
            || tokens
                .iter()
                .any(|t| matches!(t.as_str(), "screenshot" | "snip" | "screengrab")))
    {
        let year = extract_file_year(file);
        return Some((
            format!("Screenshots {year}"),
            format!("Screenshot detected from filename & timestamp ({year})"),
            false,
        ));
    }

    if has_any_token(
        &tokens,
        &[
            "bill",
            "bills",
            "invoice",
            "receipt",
            "statement",
            "gst",
            "itr",
            "tax",
            "payslip",
            "salary",
            "upi",
            "electricity",
            "broadband",
            "recharge",
            "ticket",
            "flight",
            "boarding",
            "itinerary",
            "insurance",
            "policy",
            "estimate",
            "quotation",
            "claim",
            "premium",
        ],
    ) {
        return Some((
            "Bills & Receipts".to_string(),
            "Financial/billing/insurance keyword match".to_string(),
            false,
        ));
    }

    if has_any_token(
        &tokens,
        &[
            "resume",
            "cv",
            "internship",
            "offer",
            "lor",
            "joining",
            "nda",
            "portfolio",
            "cover",
            "letterhead",
            "relieving",
            "appraisal",
        ],
    ) || lower_name.contains("cover_letter")
        || lower_name.contains("offer_letter")
    {
        return Some((
            "Internship & Career".to_string(),
            "Career/internship keyword match".to_string(),
            false,
        ));
    }

    if has_any_token(
        &tokens,
        &[
            "college",
            "notes",
            "lecture",
            "assignment",
            "syllabus",
            "semester",
            "sem",
            "exam",
            "pyq",
            "midsem",
            "endsem",
            "lab",
            "thesis",
            "dissertation",
            "slides",
            "tutorial",
            "homework",
        ],
    ) {
        return Some((
            "College Notes".to_string(),
            "Academic/study keyword match".to_string(),
            false,
        ));
    }

    if has_any_token(
        &tokens,
        &[
            "aadhaar",
            "aadhar",
            "pan",
            "passport",
            "marksheet",
            "certificate",
            "degree",
            "transcript",
            "bonafide",
            "digilocker",
            "license",
            "voter",
        ],
    ) {
        return Some((
            "IDs & Certificates".to_string(),
            "Official ID/certificate keyword match".to_string(),
            false,
        ));
    }

    if is_installer_or_archive(ext) {
        return Some((
            "Recent Installers & Archives".to_string(),
            format!("Recent .{} package (< stale threshold)", ext),
            false,
        ));
    }

    // Before falling back to generic extension folders (`Documents`, `Spreadsheets & Data`),
    // peek inside mysterious/opaque files (`10144.pdf`, `scan_002.pdf`, `Document1.docx`, `export.txt`)
    // locally in bounded O(1) memory — skipping disk reads when the filename is already descriptive!
    if file.size > 0 && is_opaque_document_filename(&tokens) {
        if let Some((ai_cat, ai_reason)) = peek_document_category(&file.path, ext) {
            return Some((ai_cat, ai_reason, true));
        }
    }

    match ext {
        "pdf" | "doc" | "docx" | "rtf" | "odt" | "txt" | "md" | "epub" | "ppt" | "pptx" => Some((
            "Documents".to_string(),
            format!("Document file (.{ext})"),
            false,
        )),
        "xls" | "xlsx" | "csv" | "tsv" | "parquet" | "json" | "xml" | "yaml" | "yml" | "sql" => {
            Some((
                "Spreadsheets & Data".to_string(),
                format!("Structured data/spreadsheet (.{ext})"),
                false,
            ))
        }
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "heic" | "bmp" | "ico" | "psd" | "ai"
        | "fig" => Some((
            "Images & Design".to_string(),
            format!("Image/design asset (.{ext})"),
            false,
        )),
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "mp3" | "wav" | "flac" | "m4a" | "ogg" => Some((
            "Media (Audio & Video)".to_string(),
            format!("Audio/video media (.{ext})"),
            false,
        )),
        "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "go" | "java" | "c" | "cpp" | "h" | "cs"
        | "sh" | "ps1" | "bat" | "ipynb" | "html" | "css" => Some((
            "Code & Notebooks".to_string(),
            format!("Source code / script (.{ext})"),
            false,
        )),
        _ => None,
    }
}

fn tokenize_filename(lower_name: &str) -> Vec<String> {
    let stem = lower_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(lower_name);

    stem.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn has_any_token(tokens: &[String], needles: &[&str]) -> bool {
    tokens
        .iter()
        .any(|t| needles.iter().any(|needle| t == needle))
}

/// Returns `true` when a filename lacks meaningful descriptive words (e.g. `10144.pdf`,
/// `Document_009.docx`, `scan_8812.txt`, `WhatsApp Document 2026-11-10.pdf`, `download (2).pdf`).
fn is_opaque_document_filename(tokens: &[String]) -> bool {
    const GENERIC_OPAQUE_WORDS: &[&str] = &[
        "doc",
        "docs",
        "document",
        "documents",
        "scan",
        "scanned",
        "camscanner",
        "adobe",
        "file",
        "download",
        "downloaded",
        "untitled",
        "unnamed",
        "export",
        "exported",
        "output",
        "attachment",
        "whatsapp",
        "telegram",
        "signal",
        "img",
        "image",
        "page",
        "print",
        "printed",
        "copy",
        "of",
        "final",
        "new",
        "draft",
        "temp",
        "tmp",
        "note",
        "random",
        "pdf",
        "txt",
        "docx",
    ];

    let meaningful_words = tokens
        .iter()
        .filter(|tok| {
            let alpha_count = tok.chars().filter(|c| c.is_ascii_alphabetic()).count();
            alpha_count >= 3 && !GENERIC_OPAQUE_WORDS.contains(&tok.as_str())
        })
        .count();

    meaningful_words == 0
}

fn extract_file_year(file: &ScannedFile) -> i32 {
    if file.modified_unix_secs > 0 {
        if let Some(dt) = Utc.timestamp_opt(file.modified_unix_secs, 0).single() {
            return dt.year();
        }
    }
    Utc::now().year()
}
