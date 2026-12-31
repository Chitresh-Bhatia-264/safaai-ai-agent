use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::{Result, SafaaiError};
use crate::models::{CROSS_DRIVE_VAULT_NAME, QUARANTINE_DIR_NAME, VAULT_DIR_NAME};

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

/// Unix/macOS locations that may only be cleaned *below* (never the directory itself).
const UNIX_PROTECTED_EXACT: &[&str] = &[
    "/home",
    "/users",
    "/media",
    "/mnt",
    "/volumes",
    "/tmp",
    "/private",
    "/private/tmp",
];

/// Unix/macOS OS trees: the directory AND everything beneath it is refused.
const UNIX_PROTECTED_TREES: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/run",
    "/opt",
    "/snap",
    "/srv",
    "/root",
    "/var",
    "/system",
    "/library",
    "/applications",
    "/cores",
    "/private/etc",
    "/private/var",
];

/// Per-user scratch areas inside protected trees that remain cleanable (e.g. macOS `$TMPDIR`).
const UNIX_TREE_EXCEPTIONS: &[&str] = &[
    "/var/folders",
    "/private/var/folders",
    "/var/tmp",
    "/private/var/tmp",
];

/// Windows trees (relative to any drive letter) where the directory AND everything beneath it is refused.
const WIN_PROTECTED_TREES: &[&str] = &[
    "/windows",
    "/windows.old",
    "/program files",
    "/program files (x86)",
    "/programdata",
    "/$recycle.bin",
    "/system volume information",
    "/recovery",
    "/boot",
    "/efi",
    "/config.msi",
    "/msocache",
    "/perflogs",
    "/$windows.~bt",
    "/$windows.~ws",
    "/users/default",
    "/users/default user",
    "/users/all users",
];

/// Validates that `root` exists, is a real directory (not itself a symlink / junction), and that
/// neither its absolute path NOR its fully resolved real path lies inside a critical OS tree.
///
/// The real-path check defeats junction/symlink tricks such as `D:\link -> C:\Windows` followed by
/// `safaai clean D:\link\System32`. Returns the absolute (non-verbatim) path so Windows Recycle Bin
/// APIs and existing journals keep working unchanged.
pub fn validate_target_root(root: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(root)?;
    let Ok(meta) = fs::symlink_metadata(&abs) else {
        return Err(SafaaiError::InvalidRoot(root.to_path_buf()));
    };

    // `is_symlink()` is true for symlinks AND NTFS junctions / mount points, but not for
    // OneDrive cloud-file reparse points, so synced folders remain usable as targets.
    if meta.file_type().is_symlink() {
        return Err(SafaaiError::SymlinkRoot(abs));
    }
    if !meta.is_dir() {
        return Err(SafaaiError::InvalidRoot(root.to_path_buf()));
    }
    if is_protected_system_root(&abs) {
        return Err(SafaaiError::ProtectedSystemRoot(abs));
    }

    if let Ok(real) = fs::canonicalize(&abs) {
        let real = strip_verbatim(&real);
        if is_protected_system_root(&real) {
            return Err(SafaaiError::ProtectedSystemRoot(real));
        }
    }

    Ok(abs)
}

/// Returns `true` when `abs_path` is a filesystem root, a bare home/users directory, Safaai's own
/// quarantine storage, or anywhere inside an operating-system / installed-software tree.
/// Matching is case-insensitive and prefix-based (`C:\Program Files\Git\usr\bin` is refused).
pub fn is_protected_system_root(abs_path: &Path) -> bool {
    let path = strip_verbatim(abs_path);

    // Filesystem root (e.g. `/`, `C:\`, `\\server\share`)
    if path.parent().is_none() {
        return true;
    }

    let norm = normalize_lower(&path);

    // Never scan Safaai's own quarantine / vault storage. Split the normalized string rather than
    // `Path::components()` so Windows-style paths (`E:\.safaai_quarantine_vault`) are recognised on
    // every platform, e.g. when a path arrives from a Windows journal or policy file.
    if norm.split('/').any(|seg| {
        seg == QUARANTINE_DIR_NAME || seg == VAULT_DIR_NAME || seg == CROSS_DRIVE_VAULT_NAME
    }) {
        return true;
    }

    // Bare user home (e.g. `C:\Users\Alice`, `/home/alice`) plus per-user application data trees
    // (`AppData`, macOS `~/Library`), while still allowing `~/Downloads`, `~/Desktop`, ...
    for env_key in ["USERPROFILE", "HOME"] {
        let Ok(home) = std::env::var(env_key) else {
            continue;
        };
        if home.trim().is_empty() {
            continue;
        }
        let abs_home =
            std::path::absolute(Path::new(&home)).unwrap_or_else(|_| PathBuf::from(&home));
        let home_norm = normalize_lower(&abs_home);
        if norm == home_norm {
            return true;
        }
        for sub in ["appdata", "library"] {
            if is_same_or_under(&norm, &format!("{home_norm}/{sub}"))
                && !is_under_user_temp(&norm, &home_norm)
            {
                return true;
            }
        }
    }

    // Windows install locations taken from the environment (covers non-`C:` system drives).
    for env_key in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "CommonProgramFiles",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            if !val.trim().is_empty() && is_same_or_under(&norm, &normalize_lower(Path::new(&val)))
            {
                return true;
            }
        }
    }

    if UNIX_PROTECTED_EXACT.contains(&norm.as_str()) {
        return true;
    }
    if UNIX_PROTECTED_TREES
        .iter()
        .any(|tree| is_same_or_under(&norm, tree))
        && !UNIX_TREE_EXCEPTIONS
            .iter()
            .any(|ok| norm.starts_with(&format!("{ok}/")))
    {
        return true;
    }

    // Windows drive-relative system trees (any drive letter)
    if let Some((drive, after_drive)) = norm.split_once(':') {
        if drive.len() == 1 {
            if matches!(after_drive, "" | "/users" | "/users/public") {
                return true;
            }
            if WIN_PROTECTED_TREES
                .iter()
                .any(|tree| is_same_or_under(after_drive, tree))
            {
                return true;
            }
        }
    }

    false
}

/// Strips Windows verbatim prefixes produced by `fs::canonicalize` (`\\?\C:\x` -> `C:\x`,
/// `\\?\UNC\srv\share` -> `\\srv\share`). Other paths are returned unchanged.
pub fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    p.to_path_buf()
}

/// Lowercased, forward-slash, no-trailing-slash form used for conservative protection matching.
fn normalize_lower(p: &Path) -> String {
    strip_verbatim(p)
        .to_string_lossy()
        .replace('\\', "/")
        .to_lowercase()
        .trim_end_matches('/')
        .to_string()
}

/// Platform-correct comparison key: case-insensitive on Windows, exact on Unix.
fn normalize_key(p: &Path) -> String {
    #[cfg(windows)]
    {
        normalize_lower(p)
    }
    #[cfg(not(windows))]
    {
        strip_verbatim(p)
            .to_string_lossy()
            .trim_end_matches('/')
            .to_string()
    }
}

/// Subfolders of the per-user temp directory (e.g. `%LOCALAPPDATA%\Temp\extract-123`) stay cleanable
/// even though the rest of `AppData` is refused.
fn is_under_user_temp(norm: &str, home_norm: &str) -> bool {
    let mut temps = vec![format!("{home_norm}/appdata/local/temp")];
    let tmp = std::env::temp_dir();
    temps.push(normalize_lower(&tmp));
    if let Ok(real) = fs::canonicalize(&tmp) {
        temps.push(normalize_lower(&real));
    }
    temps
        .iter()
        .any(|t| !t.is_empty() && norm.starts_with(&format!("{t}/")))
}

fn is_same_or_under(norm: &str, base: &str) -> bool {
    !base.is_empty() && (norm == base || norm.starts_with(&format!("{base}/")))
}

/// Lexical containment: `child` equals `base` or lies beneath it, and contains no `..` / `.` components.
/// Used to reject journal entries that point outside the folder or quarantine they belong to.
pub fn path_is_within(child: &Path, base: &Path) -> bool {
    if child
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    is_same_or_under(&normalize_key(child), &normalize_key(base))
}

/// Real-path containment: resolves the deepest existing ancestor of `path` (following any
/// symlinks / junctions) and checks that it is still inside the real path of `base`.
/// Combined with [`path_is_within`] this blocks junction-redirect tricks inside a target folder.
pub fn resolves_within(path: &Path, base: &Path) -> bool {
    let Ok(base_real) = fs::canonicalize(base) else {
        return false;
    };
    let mut cursor = Some(path);
    while let Some(p) = cursor {
        if fs::symlink_metadata(p).is_ok() {
            return fs::canonicalize(p)
                .map(|real| path_is_within(&strip_verbatim(&real), &strip_verbatim(&base_real)))
                .unwrap_or(false);
        }
        cursor = p.parent();
    }
    false
}

/// Returns `true` when the process runs with elevated rights (an elevated Windows Administrator token,
/// or effective UID 0 on Unix). Destructive CLI commands refuse to run elevated unless explicitly allowed.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        type Handle = *mut c_void;
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(process: Handle, desired_access: u32, token: *mut Handle) -> i32;
            fn GetTokenInformation(
                token: Handle,
                class: u32,
                info: *mut c_void,
                info_len: u32,
                return_len: *mut u32,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> Handle;
            fn CloseHandle(handle: Handle) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;

        // SAFETY: the token handle is closed on every path; `elevation` is a valid 4-byte out buffer.
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = 0u32;
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elevation as *mut u32).cast(),
                4,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation != 0
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Creates `dir` if needed and restricts it to the current user (plus SYSTEM and Administrators
/// on Windows; mode `0700` on Unix). Fails — so callers can fall back to private per-user storage —
/// if `dir` is a symlink/junction, is not a directory, is owned by another user, or cannot be locked down.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }

    let meta = fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "'{}' is a symlink/junction or not a directory; refusing to use it as a vault",
                dir.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("'{}' is owned by another user", dir.display()),
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    #[cfg(windows)]
    {
        restrict_dir_to_current_user(dir)?;
    }

    Ok(())
}

/// Applies a protected (non-inherited) DACL granting Full Control only to the current user,
/// SYSTEM and BUILTIN\Administrators, and limiting the object owner to READ_CONTROL so a
/// pre-created vault owned by another account cannot be re-opened by that account.
/// Inheritable ACEs propagate to existing children, closing any previously exposed vault.
#[cfg(windows)]
fn restrict_dir_to_current_user(dir: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    type Handle = *mut c_void;

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, desired_access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            sd_len: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    // SAFETY: every pointer passed below is either a live local buffer sized as the API requires
    // or an out-parameter written by the API; all LocalAlloc'd results are released with LocalFree.
    unsafe {
        let mut token: Handle = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut needed = 0u32;
        GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &mut needed);
        // u64 backing store keeps the TOKEN_USER (which starts with a pointer) correctly aligned.
        let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        );
        let token_err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(token_err);
        }

        // TOKEN_USER { User: SID_AND_ATTRIBUTES { Sid: PSID, Attributes: u32 } }
        let user_sid = *(buf.as_ptr() as *const *mut c_void);
        let mut sid_wide: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user_sid, &mut sid_wide) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        let sid_string = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wide, len));
        LocalFree(sid_wide.cast());

        let sddl = format!(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid_string})(A;OICI;RC;;;OW)"
        );
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut c_void = null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
        {
            let err = io::Error::last_os_error();
            LocalFree(sd);
            return Err(err);
        }

        let path_wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let status = SetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        );
        LocalFree(sd);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }

    Ok(())
}

pub fn is_reparse_or_symlink(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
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

    lower
        .rsplit_once('.')
        .is_some_and(|(_, ext)| TRANSIENT_EXTENSIONS.contains(&ext))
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
    looks_like_portable_app_dir(dir)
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
    #[cfg(windows)]
    {
        candidate.exists()
    }
    #[cfg(not(windows))]
    {
        if candidate.exists() {
            return true;
        }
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
        false
    }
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
