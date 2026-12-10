use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};

use crate::error::{Result, SafaaiError};
use crate::models::QUARANTINE_DIR_NAME;

const PROTECTED_DIR_NAMES: &[&str] = &[
    QUARANTINE_DIR_NAME,
    ".safaai",
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "_internal",
    ".idea",
    ".vscode",
];

const PROJECT_MARKERS: &[&str] = &[
    ".git",
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "_internal",
    ".safaaiignore",
];

const TRANSIENT_EXTENSIONS: &[&str] = &[
    "crdownload",
    "part",
    "partial",
    "download",
    "tmp",
    "temp",
    "swp",
    "lock",
];

/// Validates that `root` exists, is a directory, and is not a critical OS or drive root.
/// Uses `std::path::absolute` so Windows paths remain standard Win32 paths (compatible with OS Recycle Bin APIs).
pub fn validate_target_root(root: &Path) -> Result<PathBuf> {
    if !root.exists() || !root.is_dir() {
        return Err(SafaaiError::InvalidRoot(root.to_path_buf()));
    }

    let abs = std::path::absolute(root)?;
    if is_protected_system_root(&abs) {
        return Err(SafaaiError::ProtectedSystemRoot(abs));
    }

    Ok(abs)
}

pub fn is_protected_system_root(abs_path: &Path) -> bool {
    // Filesystem root (e.g. `/` or `C:\`)
    if abs_path.parent().is_none() {
        return true;
    }

    // Refuse cleaning the bare user home root directly (e.g., `C:\Users\Alice` or `/home/alice`),
    // while allowing subfolders like `C:\Users\Alice\Downloads`.
    for env_key in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(env_key) {
            if let Ok(abs_home) = std::path::absolute(Path::new(&home)) {
                if paths_equal_ci(abs_path, &abs_home) {
                    return true;
                }
            }
        }
    }

    let normalized = abs_path.to_string_lossy().replace('\\', "/").to_lowercase();
    let trimmed = normalized.trim_end_matches('/');

    let forbidden_exact = [
        "/bin",
        "/sbin",
        "/usr",
        "/etc",
        "/var",
        "/lib",
        "/system",
        "/applications",
        "/users",
        "/home",
    ];
    if forbidden_exact.contains(&trimmed) {
        return true;
    }

    // Windows critical system trees (e.g., C:/Windows, C:/Program Files)
    if let Some((_, after_drive)) = trimmed.split_once(':') {
        let win_forbidden = [
            "",
            "/windows",
            "/program files",
            "/program files (x86)",
            "/programdata",
            "/users",
        ];
        if win_forbidden.contains(&after_drive) {
            return true;
        }
    }

    false
}

#[cfg(windows)]
fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

#[cfg(not(windows))]
fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    a == b
}

pub fn is_reparse_or_symlink(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Detects OneDrive / iCloud / cloud-synced unhydrated placeholder files so scanning
/// never triggers accidental network downloads of cloud-only files.
pub fn is_cloud_placeholder(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        let attrs = meta.file_attributes();
        (attrs
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
            != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Skips hidden dotfiles, OS metadata files, Office lock files, and in-progress browser downloads.
pub fn is_transient_or_system_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();

    if matches!(
        lower.as_str(),
        ".ds_store" | "thumbs.db" | "desktop.ini" | ".localized"
    ) {
        return true;
    }

    // Hidden dotfiles, MS Office open-file locks (`~$doc.docx`), LibreOffice locks
    if lower.starts_with('.') || lower.starts_with("~$") || lower.starts_with(".~lock.") {
        return true;
    }

    if lower.ends_with("-wal") || lower.ends_with("-shm") {
        return true;
    }

    if let Some((_, ext)) = lower.rsplit_once('.') {
        if TRANSIENT_EXTENSIONS.contains(&ext) {
            return true;
        }
    }

    false
}

/// Checks if a subdirectory is protected (quarantine, git repo, software project, macOS `.app`, or portable Windows app).
pub fn is_protected_subdirectory(dir: &Path) -> bool {
    let Some(name_os) = dir.file_name() else {
        return false;
    };
    let name = name_os.to_string_lossy();
    let lower = name.to_ascii_lowercase();

    if lower.starts_with('.') {
        return true;
    }

    if PROTECTED_DIR_NAMES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&name))
    {
        return true;
    }

    // macOS application/framework bundles
    if lower.ends_with(".app") || lower.ends_with(".framework") || lower.ends_with(".bundle") {
        return true;
    }

    // Project root markers inside Downloads (e.g. `Downloads/my-repo/Cargo.toml`)
    for marker in PROJECT_MARKERS {
        if dir.join(marker).exists() {
            return true;
        }
    }

    // Portable Windows app heuristic: directory directly containing both `.exe` and `.dll`
    if looks_like_portable_app_dir(dir) {
        return true;
    }

    false
}

fn looks_like_portable_app_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut has_exe = false;
    let mut has_dll = false;

    for entry in entries.flatten().take(64) {
        let p = entry.path();
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case("exe") {
                has_exe = true;
            } else if ext.eq_ignore_ascii_case("dll") {
                has_dll = true;
            }
            if has_exe && has_dll {
                return true;
            }
        }
    }
    false
}

/// Picks a collision-free path by appending ` (2)`, ` (3)`, ... before the extension if needed.
/// Enforces case-insensitive uniqueness across all platforms so organized folders remain safe
/// when synced across NTFS, APFS, OneDrive, Google Drive, or ext4.
pub fn disambiguate_destination(desired: &Path, reserved_lower: &mut HashSet<String>) -> PathBuf {
    let key = desired.to_string_lossy().to_ascii_lowercase();
    if !path_or_ci_sibling_exists(desired) && !reserved_lower.contains(&key) {
        reserved_lower.insert(key);
        return desired.to_path_buf();
    }

    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let stem = desired
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = desired.extension().and_then(|e| e.to_str());

    for counter in 2u32..100_000 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({counter}).{e}"),
            _ => format!("{stem} ({counter})"),
        };
        let candidate = parent.join(candidate_name);
        let candidate_key = candidate.to_string_lossy().to_ascii_lowercase();
        if !path_or_ci_sibling_exists(&candidate) && !reserved_lower.contains(&candidate_key) {
            reserved_lower.insert(candidate_key);
            return candidate;
        }
    }

    desired.to_path_buf()
}

fn path_or_ci_sibling_exists(candidate: &Path) -> bool {
    if candidate.exists() {
        return true;
    }
    #[cfg(not(windows))]
    {
        let Some(parent) = candidate.parent() else {
            return false;
        };
        let Some(target_name) = candidate.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(target_name))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn path_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        path.to_string_lossy().to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().into_owned()
    }
}
