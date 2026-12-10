use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use walkdir::WalkDir;

use crate::error::Result;
use crate::models::{RebuildableCacheDir, ScanConfig, ScanStats, ScannedFile};
use crate::safety::{
    is_cloud_placeholder, is_protected_subdirectory, is_reparse_or_symlink,
    is_transient_or_system_file, validate_target_root,
};

const MIN_REBUILDABLE_CACHE_BYTES: u64 = 256 * 1024; // 256 KiB minimum worth surfacing

#[derive(Debug)]
pub struct RawScanOutput {
    pub root: PathBuf,
    pub files: Vec<ScannedFile>,
    pub rebuildable_caches: Vec<RebuildableCacheDir>,
    pub stats: ScanStats,
}

/// Traverses `config.root` safely without following symlinks, skipping quarantine,
/// cloud placeholders, transient lock/download files, and nested software project sources
/// (while optionally measuring rebuildable build caches like `node_modules/` and `target/`).
pub fn scan_directory(config: &ScanConfig) -> Result<RawScanOutput> {
    let root = validate_target_root(&config.root)?;
    let mut stats = ScanStats::default();
    let mut files = Vec::new();
    let mut rebuildable_caches = Vec::new();

    let self_exe = std::env::current_exe().ok();

    let mut walker_builder = WalkDir::new(&root).follow_links(false);
    if let Some(max_depth) = config.max_depth {
        walker_builder = walker_builder.max_depth(max_depth);
    }

    // Also inspect if `root` itself is a project containing rebuildable caches? No, if `root`
    // has subdirectories like `node_modules` or `target`, depth == 1 will hit them right below!
    let mut it = walker_builder.into_iter();
    while let Some(entry_res) = it.next() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                stats.permission_errors_skipped += 1;
                continue;
            }
        };

        let depth = entry.depth();
        if depth == 0 {
            continue;
        }

        let path = entry.path();

        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => {
                stats.permission_errors_skipped += 1;
                continue;
            }
        };

        if is_reparse_or_symlink(&meta) {
            stats.symlinks_skipped += 1;
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }

        if meta.is_dir() {
            if is_protected_subdirectory(path) {
                if config.detect_rebuildable_caches {
                    collect_rebuildable_caches_from_protected_dir(
                        path,
                        &root,
                        self_exe.as_deref(),
                        &mut rebuildable_caches,
                    );
                }
                stats.protected_dirs_skipped += 1;
                it.skip_current_dir();
            }
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        stats.total_files_seen += 1;

        let file_name = entry.file_name().to_string_lossy().into_owned();
        if is_transient_or_system_file(&file_name) {
            stats.transient_or_system_skipped += 1;
            continue;
        }

        if is_cloud_placeholder(&meta) {
            stats.cloud_placeholders_skipped += 1;
            continue;
        }

        let size = meta.len();
        if size == 0 {
            stats.empty_files_skipped += 1;
            continue;
        }

        let modified_unix_secs = mtime_secs(&meta);

        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        let rel_path = path.strip_prefix(&root).unwrap_or(path).to_path_buf();

        stats.eligible_files += 1;
        stats.total_bytes_eligible += size;

        files.push(ScannedFile {
            path: path.to_path_buf(),
            rel_path,
            file_name,
            extension,
            size,
            modified_unix_secs,
            depth,
        });
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    rebuildable_caches.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    Ok(RawScanOutput {
        root,
        files,
        rebuildable_caches,
        stats,
    })
}

fn collect_rebuildable_caches_from_protected_dir(
    dir: &Path,
    scan_root: &Path,
    self_exe: Option<&Path>,
    out: &mut Vec<RebuildableCacheDir>,
) {
    // Never touch a build directory containing the currently running Safaai executable!
    if let Some(exe) = self_exe {
        if exe.starts_with(dir) {
            return;
        }
    }

    let dir_name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // Case A: `dir` itself is a direct cache folder (e.g. `root/node_modules` or `root/target` next to Cargo.toml)
    if let Some(parent) = dir.parent() {
        let direct_kind = match dir_name.as_str() {
            "node_modules" if parent.join("package.json").exists() => {
                Some("Node.js node_modules (recreatable via npm/pnpm install)")
            }
            "target" if parent.join("Cargo.toml").exists() => {
                Some("Rust cargo target/ cache (recreatable via cargo build)")
            }
            ".next" if parent.join("package.json").exists() => Some("Next.js .next/ build cache"),
            "__pycache__" | ".pytest_cache" => Some("Python bytecode/pytest cache"),
            _ => None,
        };

        if let Some(kind) = direct_kind {
            push_cache_if_large(dir, parent, scan_root, kind, out);
            return;
        }
    }

    // Case B: `dir` is a nested project root (e.g. `Downloads/my-project/` containing Cargo.toml / package.json)
    // Source code inside `dir` stays 100% protected; only well-known artifact cache subdirs are surfaced!
    let candidates: &[(&str, Option<&str>, &str)] = &[
        (
            "target",
            Some("Cargo.toml"),
            "Rust cargo target/ cache (recreatable via cargo build)",
        ),
        (
            "node_modules",
            Some("package.json"),
            "Node.js node_modules (recreatable via npm/pnpm install)",
        ),
        (".next", Some("package.json"), "Next.js .next/ build cache"),
        ("__pycache__", None, "Python __pycache__ bytecode"),
        (".pytest_cache", None, "Python .pytest_cache"),
    ];

    for (sub_name, marker_opt, kind_desc) in candidates {
        if let Some(marker) = marker_opt {
            if !dir.join(marker).exists() {
                continue;
            }
        }
        let cache_path = dir.join(sub_name);
        if cache_path.is_dir() {
            if let Some(exe) = self_exe {
                if exe.starts_with(&cache_path) {
                    continue;
                }
            }
            push_cache_if_large(&cache_path, dir, scan_root, kind_desc, out);
        }
    }
}

fn push_cache_if_large(
    cache_dir: &Path,
    project_dir: &Path,
    scan_root: &Path,
    cache_kind: &str,
    out: &mut Vec<RebuildableCacheDir>,
) {
    let size = compute_dir_bytes(cache_dir);
    if size < MIN_REBUILDABLE_CACHE_BYTES {
        return;
    }
    let mtime = fs::symlink_metadata(cache_dir)
        .map(|m| mtime_secs(&m))
        .unwrap_or(0);
    let rel_path = cache_dir
        .strip_prefix(scan_root)
        .unwrap_or(cache_dir)
        .to_path_buf();

    out.push(RebuildableCacheDir {
        path: cache_dir.to_path_buf(),
        rel_path,
        project_dir: project_dir.to_path_buf(),
        cache_kind: cache_kind.to_string(),
        size,
        modified_unix_secs: mtime,
    });
}

fn compute_dir_bytes(dir: &Path) -> u64 {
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

fn mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
