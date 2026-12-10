use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct DemoSeedSummary {
    pub target_dir: PathBuf,
    pub files_created: usize,
    pub total_bytes_written: u64,
}

/// Generates a realistic chaotic "Downloads" sandbox folder for safe local testing and before/after demos.
pub fn seed_chaotic_downloads(target_dir: &Path) -> Result<DemoSeedSummary> {
    fs::create_dir_all(target_dir)?;
    let abs_dir = std::path::absolute(target_dir)?;

    let mut files_created = 0usize;
    let mut total_bytes_written = 0u64;

    // 1. Classic duplicate cluster (> 8 KiB so all 3 stages of BLAKE3 run)
    let resume_payload = deterministic_payload(b"SAFA_RESUME_PDF_V2", 96 * 1024);
    for name in [
        "resume_final_v2_REAL.pdf",
        "resume_final_v2_REAL (1).pdf",
        "Copy of resume_final_v2_REAL.pdf",
    ] {
        write_bytes(&abs_dir.join(name), &resume_payload, None)?;
        files_created += 1;
        total_bytes_written += resume_payload.len() as u64;
    }

    // 2. Duplicate installer pair
    let zoom_payload = deterministic_payload(b"ZOOM_INSTALLER_BIN", 256 * 1024);
    let sixty_five_days_ago = SystemTime::now() - Duration::from_secs(65 * 86_400);
    for name in ["ZoomInstallerFull.msi", "ZoomInstallerFull (1).msi"] {
        write_bytes(
            &abs_dir.join(name),
            &zoom_payload,
            Some(sixty_five_days_ago),
        )?;
        files_created += 1;
        total_bytes_written += zoom_payload.len() as u64;
    }

    // 3. Same size + identical first/last 4 KiB, DIFFERENT middle bytes (must NOT be marked duplicate!)
    let mut jan_data = deterministic_payload(b"SHARED_HEADER_FOOTER", 32 * 1024);
    let mut feb_data = jan_data.clone();
    jan_data[16_000] ^= 0xFF;
    feb_data[16_000] ^= 0x55;
    write_bytes(&abs_dir.join("bank_statement_jan.csv"), &jan_data, None)?;
    write_bytes(&abs_dir.join("bank_statement_feb.csv"), &feb_data, None)?;
    files_created += 2;
    total_bytes_written += (jan_data.len() + feb_data.len()) as u64;

    // 4. Stale installers & archives (backdated 45-90 days -> delete/quarantine candidates)
    let ninety_days_ago = SystemTime::now() - Duration::from_secs(90 * 86_400);
    let stale_items: &[(&str, usize, SystemTime)] = &[
        (
            "VSCodeUserSetup-x64-1.89.0.exe",
            512 * 1024,
            ninety_days_ago,
        ),
        (
            "old_hackathon_submission_2025.zip",
            384 * 1024,
            sixty_five_days_ago,
        ),
        (
            "DockerDesktopInstaller_old.exe",
            640 * 1024,
            ninety_days_ago,
        ),
    ];
    for (name, len, mtime) in stale_items {
        let buf = deterministic_payload(name.as_bytes(), *len);
        write_bytes(&abs_dir.join(name), &buf, Some(*mtime))?;
        files_created += 1;
        total_bytes_written += buf.len() as u64;
    }

    // 5. Semantic loose files across categories
    let loose_semantic_files: &[(&str, usize)] = &[
        ("Screenshot 2026-11-12 at 19.04.11.png", 48 * 1024),
        ("Screenshot_20261120_104500.jpg", 52 * 1024),
        ("electricity_bill_nov_2026.pdf", 28 * 1024),
        ("flight_ticket_blr_del_invoice.pdf", 36 * 1024),
        ("backend_internship_offer_letter.pdf", 44 * 1024),
        ("operating_systems_sem5_notes.pdf", 120 * 1024),
        ("dbms_endsem_pyq_solutions.pdf", 84 * 1024),
        ("aadhaar_card_masked.pdf", 40 * 1024),
        ("random_architecture_diagram.svg", 16 * 1024),
    ];
    for (name, len) in loose_semantic_files {
        let buf = deterministic_payload(name.as_bytes(), *len);
        write_bytes(&abs_dir.join(name), &buf, None)?;
        files_created += 1;
        total_bytes_written += buf.len() as u64;
    }

    // 6. Safety-guard verification artifacts:
    //    - Active Chrome partial download (.crdownload) -> MUST stay untouched!
    //    - Nested Rust project (`my-rust-project/Cargo.toml`) -> MUST stay untouched!
    let crdownload_buf = deterministic_payload(b"PARTIAL_ISO_STREAM", 16 * 1024);
    write_bytes(
        &abs_dir.join("ubuntu-24.04-desktop-amd64.iso.crdownload"),
        &crdownload_buf,
        None,
    )?;
    files_created += 1;
    total_bytes_written += crdownload_buf.len() as u64;

    let nested_proj = abs_dir.join("extracted-rust-repo");
    fs::create_dir_all(nested_proj.join("src"))?;
    write_bytes(
        &nested_proj.join("Cargo.toml"),
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        None,
    )?;
    write_bytes(
        &nested_proj.join("src").join("main.rs"),
        b"fn main() { println!(\"untouched!\"); }\n",
        None,
    )?;
    files_created += 2;

    Ok(DemoSeedSummary {
        target_dir: abs_dir,
        files_created,
        total_bytes_written,
    })
}

fn deterministic_payload(seed: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let mut hasher = blake3::Hasher::new();
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    xof.fill(&mut out);
    out
}

fn write_bytes(path: &Path, data: &[u8], custom_mtime: Option<SystemTime>) -> Result<()> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    f.flush()?;
    if let Some(mtime) = custom_mtime {
        let times = FileTimes::new().set_modified(mtime);
        f.set_times(times)?;
    }
    Ok(())
}
