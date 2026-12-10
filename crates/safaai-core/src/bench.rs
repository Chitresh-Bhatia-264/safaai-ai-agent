use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use crate::error::Result;
use crate::models::{format_bytes, ScanConfig};
use crate::planner::build_cleanup_plan;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ProcessMemoryStats {
    pub current_rss_bytes: u64,
    pub peak_rss_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IterationSample {
    pub iteration: usize,
    pub walk_ms: f64,
    pub dedupe_ms: f64,
    pub archive_twin_ms: f64,
    pub compress_probe_ms: f64,
    pub total_plan_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub target_root: PathBuf,
    pub iterations: usize,
    pub total_files_seen: usize,
    pub eligible_files: usize,
    pub total_bytes_eligible: u64,
    pub stage1_size_candidates: usize,
    pub stage1_eliminated_files: usize,
    pub stage2_edge_candidates: usize,
    pub stage3_full_hashed: usize,
    pub bytes_read_for_hashing: u64,
    pub io_saved_percent: f64,
    pub duplicates_found: usize,
    pub duplicate_bytes_reclaimable: u64,
    pub extracted_archives_found: usize,
    pub extracted_archive_bytes_reclaimable: u64,
    pub superseded_versions_found: usize,
    pub superseded_version_bytes_reclaimable: u64,
    pub stale_installers_found: usize,
    pub stale_installer_bytes_reclaimable: u64,
    pub rebuildable_caches_found: usize,
    pub rebuildable_cache_bytes_reclaimable: u64,
    pub compressed_files_found: usize,
    pub compression_bytes_reclaimable: u64,
    pub total_bytes_reclaimable: u64,
    pub reclaimable_percent: f64,
    pub organized_files_found: usize,
    pub content_ai_classified: usize,
    pub cold_first_run_ms: f64,
    pub min_ms: f64,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub median_walk_ms: f64,
    pub median_dedupe_ms: f64,
    pub median_archive_twin_ms: f64,
    pub median_compress_probe_ms: f64,
    pub files_per_sec: f64,
    pub logical_throughput_bytes_per_sec: f64,
    pub physical_read_bytes_per_sec: f64,
    pub current_rss_bytes: u64,
    pub peak_rss_bytes: u64,
    pub samples: Vec<IterationSample>,
}

impl BenchmarkReport {
    /// Generates a GitHub / Design-Doc ready Markdown benchmark report table.
    pub fn to_markdown_report(&self) -> String {
        let logical_rate = format!(
            "{}/s",
            format_bytes(self.logical_throughput_bytes_per_sec as u64)
        );
        let physical_rate = format!(
            "{}/s",
            format_bytes(self.physical_read_bytes_per_sec as u64)
        );
        let rss_str = if self.peak_rss_bytes > 0 {
            format!(
                "{} (current {})",
                format_bytes(self.peak_rss_bytes),
                format_bytes(self.current_rss_bytes)
            )
        } else {
            "N/A".to_string()
        };

        format!(
            "### Safaai v{} — Real-Life Read-Only Benchmark\n\n\
| Metric | Measured Result |\n\
| :--- | :--- |\n\
| **Dataset** | **{} eligible files** ({} seen) • **{}** |\n\
| **Iterations** | {} passes (100% read-only, zero disk writes) |\n\
| **Median Total Plan Latency** | **{:.2} ms** (cold #1: {:.2} ms • min: {:.2} ms • p95: {:.2} ms • max: {:.2} ms) |\n\
| **Pipeline Stage Split (Median)** | Walk: `{:.2} ms` • 3-Stage BLAKE3: `{:.2} ms` • ZIP-Twin: `{:.2} ms` • Compress & Content AI: `{:.2} ms` |\n\
| **Effective Scan Throughput** | **{logical_rate}** ({:.0} files/sec) |\n\
| **Physical Hashing Read Rate** | {physical_rate} ({} actually read from disk) |\n\
| **3-Stage BLAKE3 Funnel** | `{}` eligible -> `{}` size-eliminated (0 reads) -> `{}` edge-probed -> `{}` full-streamed |\n\
| **Disk I/O Eliminated** | **{:.1}%** physical reads avoided |\n\
| **Peak Process Memory (RSS)** | **{rss_str}** (`O(1)` bounded streaming) |\n\
| **Total Reclaimable Space Found** | **{} ({:.1}%)** |\n\
| **5-Engine Breakdown** | Duplicates: {} ({}) • ZIP-Twins: {} ({}) • Version Chains: {} ({}) • Stale Installers: {} ({}) • Dev Caches: {} ({}) • Lossless Compaction: {} ({}) |\n\
| **Semantic & Content-Peek AI** | {} files grouped ({} opaque files classified via local Content-Peek AI) |\n",
            env!("CARGO_PKG_VERSION"),
            self.eligible_files,
            self.total_files_seen,
            format_bytes(self.total_bytes_eligible),
            self.iterations,
            self.median_ms,
            self.cold_first_run_ms,
            self.min_ms,
            self.p95_ms,
            self.max_ms,
            self.median_walk_ms,
            self.median_dedupe_ms,
            self.median_archive_twin_ms,
            self.median_compress_probe_ms,
            self.files_per_sec,
            format_bytes(self.bytes_read_for_hashing),
            self.eligible_files,
            self.stage1_eliminated_files,
            self.stage1_size_candidates,
            self.stage3_full_hashed,
            self.io_saved_percent,
            format_bytes(self.total_bytes_reclaimable),
            self.reclaimable_percent,
            self.duplicates_found,
            format_bytes(self.duplicate_bytes_reclaimable),
            self.extracted_archives_found,
            format_bytes(self.extracted_archive_bytes_reclaimable),
            self.superseded_versions_found,
            format_bytes(self.superseded_version_bytes_reclaimable),
            self.stale_installers_found,
            format_bytes(self.stale_installer_bytes_reclaimable),
            self.rebuildable_caches_found,
            format_bytes(self.rebuildable_cache_bytes_reclaimable),
            self.compressed_files_found,
            format_bytes(self.compression_bytes_reclaimable),
            self.organized_files_found,
            self.content_ai_classified,
        )
    }
}

/// Runs a 100% read-only, single-pass-per-iteration benchmark on `config.root` (touches zero files).
pub fn benchmark_folder(config: &ScanConfig, iterations: usize) -> Result<BenchmarkReport> {
    let iters = iterations.max(1);
    let mut samples = Vec::with_capacity(iters);
    let mut last_plan = None;

    for i in 1..=iters {
        let t_plan = Instant::now();
        let plan = build_cleanup_plan(config)?;
        let total_plan_ms = t_plan.elapsed().as_secs_f64() * 1000.0;

        samples.push(IterationSample {
            iteration: i,
            walk_ms: plan.stats.walk_ms,
            dedupe_ms: plan.stats.dedupe_ms,
            archive_twin_ms: plan.stats.archive_twin_ms,
            compress_probe_ms: plan.stats.compress_probe_ms,
            total_plan_ms,
        });
        last_plan = Some(plan);
    }

    let mem = query_process_memory().unwrap_or_default();
    let plan = last_plan.expect("at least 1 iteration");
    let cold_first_run_ms = samples[0].total_plan_ms;

    let totals = sorted_metric(&samples, |s| s.total_plan_ms);
    let walks = sorted_metric(&samples, |s| s.walk_ms);
    let dedupes = sorted_metric(&samples, |s| s.dedupe_ms);
    let archives = sorted_metric(&samples, |s| s.archive_twin_ms);
    let probes = sorted_metric(&samples, |s| s.compress_probe_ms);

    let min_ms = totals[0];
    let max_ms = *totals.last().unwrap();
    let median_ms = percentile_sorted(&totals, 0.50);
    let p95_ms = percentile_sorted(&totals, 0.95);
    let median_walk_ms = percentile_sorted(&walks, 0.50);
    let median_dedupe_ms = percentile_sorted(&dedupes, 0.50);
    let median_archive_twin_ms = percentile_sorted(&archives, 0.50);
    let median_compress_probe_ms = percentile_sorted(&probes, 0.50);

    let median_secs = (median_ms / 1000.0).max(1e-6);
    let dedupe_secs = (median_dedupe_ms / 1000.0).max(1e-6);
    let files_per_sec = plan.stats.eligible_files as f64 / median_secs;
    let logical_throughput_bytes_per_sec = plan.stats.total_bytes_eligible as f64 / median_secs;
    let physical_read_bytes_per_sec = plan.stats.bytes_read_for_hashing as f64 / dedupe_secs;

    let stage1_size_candidates = plan.stats.stage1_size_candidates;
    let stage1_eliminated_files = plan
        .stats
        .eligible_files
        .saturating_sub(stage1_size_candidates);

    let reclaimable_percent = if plan.stats.total_bytes_eligible == 0 {
        0.0
    } else {
        (plan
            .total_bytes_reclaimable
            .min(plan.stats.total_bytes_eligible) as f64
            / plan.stats.total_bytes_eligible as f64)
            * 100.0
    };

    Ok(BenchmarkReport {
        target_root: plan.target_root,
        iterations: iters,
        total_files_seen: plan.stats.total_files_seen,
        eligible_files: plan.stats.eligible_files,
        total_bytes_eligible: plan.stats.total_bytes_eligible,
        stage1_size_candidates,
        stage1_eliminated_files,
        stage2_edge_candidates: plan.stats.stage2_edge_candidates,
        stage3_full_hashed: plan.stats.stage3_full_hashed,
        bytes_read_for_hashing: plan.stats.bytes_read_for_hashing,
        io_saved_percent: plan.stats.io_saved_percent(),
        duplicates_found: plan.duplicates_count,
        duplicate_bytes_reclaimable: plan.duplicate_bytes_reclaimable,
        extracted_archives_found: plan.extracted_archives_count,
        extracted_archive_bytes_reclaimable: plan.extracted_archive_bytes_reclaimable,
        superseded_versions_found: plan.superseded_versions_count,
        superseded_version_bytes_reclaimable: plan.superseded_version_bytes_reclaimable,
        stale_installers_found: plan.stale_installers_count,
        stale_installer_bytes_reclaimable: plan.stale_installer_bytes_reclaimable,
        rebuildable_caches_found: plan.rebuildable_caches_count,
        rebuildable_cache_bytes_reclaimable: plan.rebuildable_cache_bytes_reclaimable,
        compressed_files_found: plan.compressed_files_count,
        compression_bytes_reclaimable: plan.compression_bytes_reclaimable,
        total_bytes_reclaimable: plan.total_bytes_reclaimable,
        reclaimable_percent,
        organized_files_found: plan.organized_files_count,
        content_ai_classified: plan.stats.content_ai_classified,
        cold_first_run_ms,
        min_ms,
        median_ms,
        p95_ms,
        max_ms,
        median_walk_ms,
        median_dedupe_ms,
        median_archive_twin_ms,
        median_compress_probe_ms,
        files_per_sec,
        logical_throughput_bytes_per_sec,
        physical_read_bytes_per_sec,
        current_rss_bytes: mem.current_rss_bytes,
        peak_rss_bytes: mem.peak_rss_bytes,
        samples,
    })
}

/// Queries live OS kernel current & peak Resident Set Size (Working Set) for this process.
pub fn query_process_memory() -> Option<ProcessMemoryStats> {
    #[cfg(windows)]
    {
        query_process_memory_windows()
    }
    #[cfg(target_os = "linux")]
    {
        query_process_memory_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

#[cfg(windows)]
fn query_process_memory_windows() -> Option<ProcessMemoryStats> {
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    type GetProcessMemoryInfoFn =
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut ProcessMemoryCounters, u32) -> i32;

    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            h_module: *mut core::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
    }

    unsafe {
        let kernel32_wide: [u16; 13] = [
            b'k' as u16,
            b'e' as u16,
            b'r' as u16,
            b'n' as u16,
            b'e' as u16,
            b'l' as u16,
            b'3' as u16,
            b'2' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        let h_mod = GetModuleHandleW(kernel32_wide.as_ptr());
        if h_mod.is_null() {
            return None;
        }
        let proc_ptr = GetProcAddress(h_mod, c"K32GetProcessMemoryInfo".as_ptr().cast::<u8>());
        if proc_ptr.is_null() {
            return None;
        }

        let get_mem_info: GetProcessMemoryInfoFn = core::mem::transmute(proc_ptr);
        let mut counters = ProcessMemoryCounters {
            cb: core::mem::size_of::<ProcessMemoryCounters>() as u32,
            ..Default::default()
        };
        let ok = get_mem_info(
            GetCurrentProcess(),
            &mut counters,
            core::mem::size_of::<ProcessMemoryCounters>() as u32,
        );
        if ok == 0 {
            return None;
        }

        Some(ProcessMemoryStats {
            current_rss_bytes: counters.working_set_size as u64,
            peak_rss_bytes: counters.peak_working_set_size as u64,
        })
    }
}

#[cfg(target_os = "linux")]
fn query_process_memory_linux() -> Option<ProcessMemoryStats> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let mut current_kib = 0u64;
    let mut peak_kib = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            current_kib = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            peak_kib = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    if current_kib == 0 && peak_kib == 0 {
        None
    } else {
        Some(ProcessMemoryStats {
            current_rss_bytes: current_kib * 1024,
            peak_rss_bytes: peak_kib.max(current_kib) * 1024,
        })
    }
}

/// Seeds a realistic chaotic workload exercising all 5 space engines + local Content-Peek AI.
pub fn seed_synthetic_workload(dir: &Path, total_files: usize) -> Result<u64> {
    fs::create_dir_all(dir)?;
    let mut written = 0u64;
    let old_mtime = SystemTime::now() - Duration::from_secs(60 * 86_400);
    let recent_older_mtime = SystemTime::now() - Duration::from_secs(5 * 86_400);

    let categories = [
        ("electricity_bill", "pdf"),
        ("gst_invoice", "pdf"),
        ("Screenshot 2026-11-15", "png"),
        ("sem5_lecture_notes", "pdf"),
        ("internship_resume_v2", "pdf"),
        ("aadhaar_document", "pdf"),
        ("monthly_metrics", "csv"),
        ("setup_installer", "msi"),
    ];

    let shared_dup_payload = xof_bytes(b"SYNTHETIC_DUP_CLUSTER_A", 24 * 1024);

    // Seed an already-extracted `.zip` twin pair (`sdk_bundle_2026.zip` + `sdk_bundle_2026/`)
    let extracted_folder = dir.join("sdk_bundle_2026");
    fs::create_dir_all(&extracted_folder)?;
    let inner_bytes = "Safaai synthetic SDK bundle readme & payload\n".repeat(120);
    fs::write(extracted_folder.join("README.txt"), inner_bytes.as_bytes())?;
    written += inner_bytes.len() as u64;

    let twin_zip_path = dir.join("sdk_bundle_2026.zip");
    {
        let zf = File::create(&twin_zip_path)?;
        let mut zw = ZipWriter::new(zf);
        zw.start_file("sdk_bundle_2026/README.txt", SimpleFileOptions::default())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        zw.write_all(inner_bytes.as_bytes())?;
        zw.finish()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    written += fs::metadata(&twin_zip_path)?.len();

    // Seed a superseded installer version chain (`CursorSetup-x64-1.1.0.exe` vs `CursorSetup-x64-1.2.0.exe`)
    let v1_bytes = xof_bytes(b"CURSOR_V1", 40 * 1024);
    let v2_bytes = xof_bytes(b"CURSOR_V2", 42 * 1024);
    write_with_mtime(
        &dir.join("CursorSetup-x64-1.1.0.exe"),
        &v1_bytes,
        Some(recent_older_mtime),
    )?;
    write_with_mtime(&dir.join("CursorSetup-x64-1.2.0.exe"), &v2_bytes, None)?;
    written += (v1_bytes.len() + v2_bytes.len()) as u64;

    let remaining = total_files.saturating_sub(4);
    for i in 0..remaining {
        let (prefix, ext) = categories[i % categories.len()];
        let (name, payload, mtime) = if i % 7 == 0 {
            let copy_idx = i / 7;
            let fname = if copy_idx == 0 {
                format!("{prefix}_master.{ext}")
            } else {
                format!("{prefix}_master ({copy_idx}).{ext}")
            };
            (fname, shared_dup_payload.clone(), None)
        } else if i % 10 == 0 {
            let sz = 32 * 1024 + (i * 137) % (64 * 1024);
            let buf = xof_bytes(format!("STALE_{i}").as_bytes(), sz);
            (format!("OldInstaller_{i}.exe"), buf, Some(old_mtime))
        } else if i % 19 == 0 {
            // Opaque numeric PDF (`10019.pdf`) with compressed FlateDecode billing stream for Content-Peek AI!
            let pdf_bytes = build_synthetic_flate_pdf(&format!(
                "BSES Rajdhani Electricity Tax Invoice #{i} GSTIN 07AAACB1234F1Z5 Amount Payable Rupees 2450"
            ));
            (format!("{}.pdf", 10_000 + i), pdf_bytes, None)
        } else if i % 23 == 0 {
            // Highly compressible structured log/CSV (> 64 KiB) for lossless compaction engine!
            let compressible = format!(
                "timestamp,service,latency_ms,status\n2026-12-01T10:00:00Z,auth-gateway,{i},200_OK\n"
            )
            .repeat(1100)
            .into_bytes();
            (format!("server_metrics_{i}.csv"), compressible, None)
        } else {
            let sz = 4096 + i * 31 + (i % 17) * 512;
            let buf = xof_bytes(format!("UNIQUE_{i}").as_bytes(), sz);
            (format!("{prefix}_{i}.{ext}"), buf, None)
        };

        let p = dir.join(name);
        write_with_mtime(&p, &payload, mtime)?;
        written += payload.len() as u64;
    }

    Ok(written)
}

fn write_with_mtime(path: &Path, payload: &[u8], mtime: Option<SystemTime>) -> Result<()> {
    let mut f = File::create(path)?;
    f.write_all(payload)?;
    if let Some(mt) = mtime {
        f.set_times(FileTimes::new().set_modified(mt))?;
    }
    Ok(())
}

fn build_synthetic_flate_pdf(text: &str) -> Vec<u8> {
    let stream_body = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = encoder.write_all(stream_body.as_bytes());
    let compressed = encoder.finish().unwrap_or_default();

    let mut pdf = Vec::with_capacity(compressed.len() + 256);
    pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Length ");
    pdf.extend_from_slice(compressed.len().to_string().as_bytes());
    pdf.extend_from_slice(b" /Filter /FlateDecode >>\nstream\n");
    pdf.extend_from_slice(&compressed);
    pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    pdf
}

fn sorted_metric<F>(samples: &[IterationSample], f: F) -> Vec<f64>
where
    F: Fn(&IterationSample) -> f64,
{
    let mut vals: Vec<f64> = samples.iter().map(f).collect();
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    vals
}

fn xof_bytes(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(seed);
    h.finalize_xof().fill(&mut out);
    out
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
