use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::{write::DeflateEncoder, Compression};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

const PROBE_SAMPLE_LEN: usize = 32 * 1024;
const STREAM_CHUNK: usize = 64 * 1024;

const INCOMPRESSIBLE_MEDIA_EXTS: &[&str] = &[
    "zip", "7z", "rar", "gz", "tgz", "xz", "bz2", "zst", "lz4", "mp4", "mkv", "mov", "webm", "avi",
    "mp3", "m4a", "ogg", "flac", "aac", "jpg", "jpeg", "webp", "heic", "woff", "woff2",
];

#[derive(Debug, Clone, Copy)]
pub struct VolumeCompressionProfile {
    pub cluster_size: u64,
    pub supports_ntfs_transparent: bool,
}

/// Queries the target volume's cluster allocation size and whether it is NTFS (supporting
/// transparent Windows 10/11 `WOF LZX` / `LZNT1` kernel compression with zero file renaming!).
#[cfg(windows)]
pub fn query_volume_profile(path: &Path) -> VolumeCompressionProfile {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceW(
            lp_root_path_name: *const u16,
            lp_sectors_per_cluster: *mut u32,
            lp_bytes_per_sector: *mut u32,
            lp_number_of_free_clusters: *mut u32,
            lp_total_number_of_clusters: *mut u32,
        ) -> i32;

        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
    }

    let root = extract_win_volume_root(path);
    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut spc = 8u32;
    let mut bps = 512u32;
    let mut free_c = 0u32;
    let mut total_c = 0u32;
    let cluster_size = unsafe {
        if GetDiskFreeSpaceW(wide.as_ptr(), &mut spc, &mut bps, &mut free_c, &mut total_c) != 0 {
            (spc as u64).saturating_mul(bps as u64).max(4096)
        } else {
            4096
        }
    };

    let mut fs_flags = 0u32;
    let mut fs_name_buf = [0u16; 32];
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut fs_flags,
            fs_name_buf.as_mut_ptr(),
            fs_name_buf.len() as u32,
        )
    };

    let supports_ntfs_transparent = if ok != 0 {
        let nul_pos = fs_name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name_buf.len());
        let fs_name = String::from_utf16_lossy(&fs_name_buf[..nul_pos]);
        fs_name.eq_ignore_ascii_case("NTFS")
    } else {
        false
    };

    VolumeCompressionProfile {
        cluster_size,
        supports_ntfs_transparent,
    }
}

#[cfg(not(windows))]
pub fn query_volume_profile(_path: &Path) -> VolumeCompressionProfile {
    VolumeCompressionProfile {
        cluster_size: 4096,
        supports_ntfs_transparent: false,
    }
}

#[cfg(windows)]
fn extract_win_volume_root(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return PathBuf::from(format!("{}:\\", bytes[0] as char));
    }
    path.to_path_buf()
}

/// Returns the EXACT physical bytes allocated on disk for `path` (matching Windows Explorer
/// `Properties -> Size on disk` via Win32 `GetCompressedFileSizeW` + cluster alignment).
#[cfg(windows)]
pub fn query_file_size_on_disk(path: &Path, logical_size: u64, cluster_size: u64) -> u64 {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCompressedFileSizeW(lp_file_name: *const u16, lp_file_size_high: *mut u32) -> u32;
    }
    const INVALID_FILE_SIZE: u32 = 0xFFFF_FFFF;

    if logical_size == 0 {
        return 0;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut high = 0u32;
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE {
        return round_up_cluster(logical_size, cluster_size);
    }

    let raw = ((high as u64) << 32) | (low as u64);
    if raw < logical_size {
        // WOF (LZX/XPRESS) or NTFS LZNT1 compressed: `GetCompressedFileSizeW` already returns
        // the exact physical cluster-aligned allocation on disk!
        raw
    } else {
        round_up_cluster(raw, cluster_size)
    }
}

#[cfg(not(windows))]
pub fn query_file_size_on_disk(_path: &Path, logical_size: u64, cluster_size: u64) -> u64 {
    round_up_cluster(logical_size, cluster_size)
}

pub fn round_up_cluster(bytes: u64, cluster_size: u64) -> u64 {
    if bytes == 0 || cluster_size == 0 {
        return bytes;
    }
    let rem = bytes % cluster_size;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(cluster_size - rem)
    }
}

/// Probes whether a file can physically shrink `Size on disk` by at least 1 full filesystem cluster!
/// On NTFS: uses transparent Kernel `LZX` (files keep their exact `.pdf`/`.csv` names — works down to 8 KiB!).
/// On ExFAT/FAT/Unix: uses verified `.zip` compaction when savings beat `cluster_size`.
pub fn probe_lossless_compressibility(
    path: &Path,
    file_size: u64,
    ext: &str,
    vol: VolumeCompressionProfile,
) -> Option<(u64, u64, bool /* transparent_ntfs */)> {
    let min_size = if vol.supports_ntfs_transparent {
        8 * 1024
    } else {
        (vol.cluster_size + 4096).max(32 * 1024)
    };

    if file_size < min_size || file_size > 2 * 1024 * 1024 * 1024 {
        return None;
    }
    if INCOMPRESSIBLE_MEDIA_EXTS.contains(&ext) {
        return None;
    }

    // Skip files that are ALREADY WOF/NTFS compressed on disk; avoid Win32 syscall on non-NTFS volumes!
    let current_on_disk = if vol.supports_ntfs_transparent {
        let on_disk = query_file_size_on_disk(path, file_size, vol.cluster_size);
        if on_disk + vol.cluster_size <= round_up_cluster(file_size, vol.cluster_size) {
            return None;
        }
        on_disk
    } else {
        round_up_cluster(file_size, vol.cluster_size)
    };

    let mut f = File::open(path).ok()?;
    let sample_len = (file_size as usize).min(PROBE_SAMPLE_LEN);
    let offset = if file_size > sample_len as u64 {
        (file_size - sample_len as u64) / 2
    } else {
        0
    };
    if offset > 0 {
        f.seek(SeekFrom::Start(offset)).ok()?;
    }

    let mut sample = vec![0u8; sample_len];
    f.read_exact(&mut sample).ok()?;

    let mut enc = DeflateEncoder::new(Vec::with_capacity(sample_len / 2), Compression::default());
    enc.write_all(&sample).ok()?;
    let compressed_sample = enc.finish().ok()?;

    // LZX typically achieves ~8-12% tighter compression than fast DEFLATE on PDFs/binaries/docs
    let raw_ratio = compressed_sample.len() as f64 / sample_len as f64;
    let effective_ratio = if vol.supports_ntfs_transparent {
        (raw_ratio * 0.93).min(raw_ratio)
    } else {
        raw_ratio
    };

    let max_ratio = if vol.supports_ntfs_transparent {
        0.90
    } else {
        0.80
    };
    if effective_ratio > max_ratio {
        return None;
    }

    let overhead = if vol.supports_ntfs_transparent {
        0
    } else {
        256
    };
    let est_raw = ((file_size as f64 * effective_ratio) as u64).saturating_add(overhead);
    let est_on_disk = round_up_cluster(est_raw, vol.cluster_size);

    if est_on_disk >= current_on_disk {
        return None;
    }
    let on_disk_savings = current_on_disk - est_on_disk;
    if on_disk_savings < vol.cluster_size {
        return None;
    }

    Some((est_on_disk, on_disk_savings, vol.supports_ntfs_transparent))
}

/// Applies transparent Windows 10/11 Kernel `WOF LZX` (or `LZNT1` fallback) compression IN-PLACE!
/// - File keeps its exact name, extension, and bytes (`report.pdf` stays `report.pdf`!).
/// - Every application opens it normally at kernel speed.
/// - Reverts automatically if actual `GetCompressedFileSizeW` (`Size on disk`) did not decrease!
#[cfg(windows)]
pub fn apply_transparent_ntfs_compression(
    path: &Path,
    logical_size: u64,
    cluster_size: u64,
) -> io::Result<(u64 /* before_on_disk */, u64 /* after_on_disk */)> {
    use std::fs::OpenOptions;
    use std::os::windows::io::AsRawHandle;

    const FSCTL_SET_EXTERNAL_BACKING: u32 = 0x0009_030C;
    const FSCTL_SET_COMPRESSION: u32 = 0x0009_C040;
    const WOF_CURRENT_VERSION: u32 = 1;
    const WOF_PROVIDER_FILE: u32 = 2;
    const FILE_PROVIDER_CURRENT_VERSION: u32 = 1;
    const FILE_PROVIDER_COMPRESSION_LZX: u32 = 1;
    const COMPRESSION_FORMAT_DEFAULT: u16 = 1;

    #[repr(C)]
    struct WofInput {
        wof_version: u32,
        wof_provider: u32,
        file_version: u32,
        algorithm: u32,
        flags: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            h_device: *mut std::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const std::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut std::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
    }

    let before_on_disk = query_file_size_on_disk(path, logical_size, cluster_size);

    // 1. Try Windows 10/11 WOF LZX (strongest transparent kernel compressor!)
    let mut succeeded = false;
    if let Ok(ro_file) = File::open(path) {
        let input = WofInput {
            wof_version: WOF_CURRENT_VERSION,
            wof_provider: WOF_PROVIDER_FILE,
            file_version: FILE_PROVIDER_CURRENT_VERSION,
            algorithm: FILE_PROVIDER_COMPRESSION_LZX,
            flags: 0,
        };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                ro_file.as_raw_handle() as *mut _,
                FSCTL_SET_EXTERNAL_BACKING,
                &input as *const _ as *const _,
                std::mem::size_of::<WofInput>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            succeeded = true;
        }
    }

    // 2. Fallback to classic NTFS LZNT1 compression if WOF wasn't accepted
    if !succeeded {
        let rw_file = OpenOptions::new().read(true).write(true).open(path)?;
        let fmt: u16 = COMPRESSION_FORMAT_DEFAULT;
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                rw_file.as_raw_handle() as *mut _,
                FSCTL_SET_COMPRESSION,
                &fmt as *const _ as *const _,
                std::mem::size_of::<u16>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let after_on_disk = query_file_size_on_disk(path, logical_size, cluster_size);
    if after_on_disk >= before_on_disk {
        let _ = remove_transparent_ntfs_compression(path);
        return Err(io::Error::other(
            "Kernel compression did not reduce physical cluster allocation; reverted",
        ));
    }

    Ok((before_on_disk, after_on_disk))
}

#[cfg(not(windows))]
pub fn apply_transparent_ntfs_compression(
    _path: &Path,
    _logical_size: u64,
    _cluster_size: u64,
) -> io::Result<(u64, u64)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "NTFS compression only available on Windows",
    ))
}

/// Removes transparent WOF LZX / NTFS LZNT1 compression during 1-Click Undo.
#[cfg(windows)]
pub fn remove_transparent_ntfs_compression(path: &Path) -> io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::windows::io::AsRawHandle;

    const FSCTL_DELETE_EXTERNAL_BACKING: u32 = 0x0009_0314;
    const FSCTL_SET_COMPRESSION: u32 = 0x0009_C040;
    const COMPRESSION_FORMAT_NONE: u16 = 0;

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            h_device: *mut std::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const std::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut std::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
    }

    if let Ok(ro_file) = File::open(path) {
        let mut returned = 0u32;
        unsafe {
            let _ = DeviceIoControl(
                ro_file.as_raw_handle() as *mut _,
                FSCTL_DELETE_EXTERNAL_BACKING,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            );
        }
    }

    if let Ok(rw_file) = OpenOptions::new().read(true).write(true).open(path) {
        let fmt: u16 = COMPRESSION_FORMAT_NONE;
        let mut returned = 0u32;
        unsafe {
            let _ = DeviceIoControl(
                rw_file.as_raw_handle() as *mut _,
                FSCTL_SET_COMPRESSION,
                &fmt as *const _ as *const _,
                std::mem::size_of::<u16>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            );
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn remove_transparent_ntfs_compression(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Fallback for ExFAT / FAT32 / Unix: Compresses `source_path` into `<dest_zip_path>`,
/// verifies `blake3` round-trip integrity, AND verifies actual cluster-aligned `Size on disk` decreased!
pub fn compress_file_verified_zip(
    source_path: &Path,
    dest_zip_path: &Path,
    cluster_size: u64,
) -> io::Result<(String, u64, u64)> {
    let entry_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    let tmp_zip = dest_zip_path.with_extension("zip.safaai_part");
    if let Some(parent) = tmp_zip.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut src = File::open(source_path)?;
    let mut orig_hasher = blake3::Hasher::new();
    let mut orig_size = 0u64;

    {
        let out_file = File::create(&tmp_zip)?;
        let mut zw = ZipWriter::new(out_file);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .large_file(true);
        zw.start_file(&entry_name, opts)
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut buf = vec![0u8; STREAM_CHUNK];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            orig_hasher.update(&buf[..n]);
            zw.write_all(&buf[..n])?;
            orig_size += n as u64;
        }
        let mut finished = zw.finish().map_err(|e| io::Error::other(e.to_string()))?;
        finished.flush()?;
        // Durability: the archive must be on stable storage before the caller deletes the original.
        finished.sync_all()?;
    }

    let orig_blake3 = orig_hasher.finalize().to_hex().to_string();
    let zip_size = fs::metadata(&tmp_zip)?.len();

    let orig_on_disk = query_file_size_on_disk(source_path, orig_size, cluster_size);
    let zip_on_disk = query_file_size_on_disk(&tmp_zip, zip_size, cluster_size);

    if zip_on_disk >= orig_on_disk {
        let _ = fs::remove_file(&tmp_zip);
        return Err(io::Error::other(
            "Archive did not reduce cluster-aligned Size on disk; keeping original file",
        ));
    }

    {
        let verify_file = File::open(&tmp_zip)?;
        let mut archive =
            ZipArchive::new(verify_file).map_err(|e| io::Error::other(e.to_string()))?;
        let mut zf = archive
            .by_index(0)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut verify_hasher = blake3::Hasher::new();
        let mut verify_len = 0u64;
        let mut buf = vec![0u8; STREAM_CHUNK];
        loop {
            let n = zf.read(&mut buf)?;
            if n == 0 {
                break;
            }
            verify_hasher.update(&buf[..n]);
            verify_len += n as u64;
        }
        let verify_hex = verify_hasher.finalize().to_hex().to_string();
        if verify_len != orig_size || verify_hex != orig_blake3 {
            let _ = fs::remove_file(&tmp_zip);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "BLAKE3 round-trip mismatch after compression — aborted safely",
            ));
        }
    }

    fs::rename(&tmp_zip, dest_zip_path)?;
    Ok((orig_blake3, orig_on_disk, zip_on_disk))
}

pub fn decompress_verified_zip(
    zip_path: &Path,
    restore_path: &Path,
    expected_blake3: Option<&str>,
) -> io::Result<u64> {
    let f = File::open(zip_path)?;
    let mut archive = ZipArchive::new(f).map_err(|e| io::Error::other(e.to_string()))?;
    let mut zf = archive
        .by_index(0)
        .map_err(|e| io::Error::other(e.to_string()))?;

    if let Some(parent) = restore_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_restore = restore_path.with_extension("safaai_restore_part");
    let mut out = File::create(&tmp_restore)?;
    let mut hasher = blake3::Hasher::new();
    let mut written = 0u64;
    let mut buf = vec![0u8; STREAM_CHUNK];

    loop {
        let n = zf.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        written += n as u64;
    }
    out.flush()?;
    out.sync_all()?;
    drop(out);
    drop(zf);
    drop(archive);

    if let Some(expected) = expected_blake3 {
        let actual = hasher.finalize().to_hex().to_string();
        if actual != expected {
            let _ = fs::remove_file(&tmp_restore);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "BLAKE3 hash mismatch while decompressing during Undo",
            ));
        }
    }

    fs::rename(&tmp_restore, restore_path)?;
    fs::remove_file(zip_path)?;
    Ok(written)
}

/// Archives with more entries than this are never treated as redundant (bounded work, no CD bombs).
const TWIN_MAX_ENTRIES: usize = 4096;
/// Upper bound on extracted bytes re-read to verify CRC32s for one archive.
const TWIN_MAX_VERIFY_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// A file entry from the archive's central directory: safe relative path, size and CRC32.
struct TwinEntry {
    rel: PathBuf,
    size: u64,
    crc32: u32,
}

/// Returns the extracted folder only if EVERY file in `zip_path` already exists beside it with the exact
/// same size AND CRC32 — i.e. deleting the archive cannot lose a single byte. Archives with unsafe entry
/// names (absolute, drive-qualified, `..`), symlinks, or more than [`TWIN_MAX_ENTRIES`] entries are never
/// considered redundant. Previously only the *names* of a few entries were checked, so a `backup.zip`
/// holding older, unique data next to a `backup/` folder was wrongly quarantined.
pub fn detect_extracted_archive_twin(zip_path: &Path) -> Option<PathBuf> {
    let parent = zip_path.parent()?;
    let stem = zip_path.file_stem()?.to_str()?;

    let f = File::open(zip_path).ok()?;
    let mut archive = ZipArchive::new(f).ok()?;
    if archive.is_empty() || archive.len() > TWIN_MAX_ENTRIES {
        return None;
    }

    let mut entries = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).ok()?;
        if entry.is_symlink() {
            return None;
        }
        // `enclosed_name` rejects absolute paths, drive prefixes and `..` traversal.
        let rel = entry.enclosed_name()?;
        if entry.is_dir() {
            continue;
        }
        entries.push(TwinEntry {
            rel,
            size: entry.size(),
            crc32: entry.crc32(),
        });
    }
    if entries.is_empty() {
        return None;
    }

    // Layout A: `report.zip` extracted into `report/` (entries relative to the sibling folder).
    let sibling_dir = parent.join(stem);
    if sibling_dir.is_dir() && extracted_copy_matches(&sibling_dir, &entries) {
        return Some(sibling_dir);
    }

    // Layout B: every entry lives under one top-level folder that was extracted next to the zip.
    let first_top = entries[0].rel.components().next()?.as_os_str().to_owned();
    let single_top = entries.iter().all(|e| {
        e.rel.components().count() > 1
            && e.rel.components().next().map(|c| c.as_os_str()) == Some(first_top.as_os_str())
    });
    if single_top {
        let inner_dir = parent.join(&first_top);
        if inner_dir.is_dir() && extracted_copy_matches(parent, &entries) {
            return Some(inner_dir);
        }
    }

    None
}

/// Two passes: cheap metadata (existence, regular file, exact size) for all entries, then CRC32 of the
/// on-disk bytes. Any mismatch or over-budget archive means "not a redundant twin".
fn extracted_copy_matches(base: &Path, entries: &[TwinEntry]) -> bool {
    let mut total = 0u64;
    for e in entries {
        let Ok(meta) = fs::symlink_metadata(base.join(&e.rel)) else {
            return false;
        };
        if !meta.is_file() || meta.len() != e.size {
            return false;
        }
        total = total.saturating_add(e.size);
        if total > TWIN_MAX_VERIFY_BYTES {
            return false;
        }
    }

    let mut buf = vec![0u8; STREAM_CHUNK];
    entries.iter().all(|e| {
        let Ok(mut f) = File::open(base.join(&e.rel)) else {
            return false;
        };
        let mut hasher = crc32fast::Hasher::new();
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(_) => return false,
            }
        }
        hasher.finalize() == e.crc32
    })
}
