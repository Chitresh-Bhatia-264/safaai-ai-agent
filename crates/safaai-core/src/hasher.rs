use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;

use crate::models::{DuplicateGroup, ScannedFile};

const EDGE_CHUNK_SIZE: usize = 4096;
const SMALL_FILE_THRESHOLD: u64 = (EDGE_CHUNK_SIZE * 2) as u64; // 8 KiB
const STREAM_BUF_SIZE: usize = 256 * 1024; // 256 KiB NVMe-aligned streaming buffer

#[derive(Debug, Clone, Default)]
pub struct DedupeOutcome {
    pub groups: Vec<DuplicateGroup>,
    pub bytes_read: u64,
    pub stage1_size_candidates: usize,
    pub stage2_edge_candidates: usize,
    pub stage3_full_hashed: usize,
}

#[derive(Debug, Clone)]
enum Stage2Digest {
    /// File was <= 8 KiB, so reading it once already produced the full cryptographic BLAKE3 hash.
    Full(String),
    /// File was > 8 KiB; holds the 8 KiB edge fingerprint (first 4 KiB + last 4 KiB + size).
    Edge([u8; 32]),
}

/// Computes the full streaming BLAKE3 hex digest and byte length of `path`.
pub fn hash_file_blake3(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    let mut total_read = 0u64;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_read += n as u64;
    }

    Ok((hasher.finalize().to_hex().to_string(), total_read))
}

/// 3-stage exact duplicate detector:
///   1. Exact byte size grouping (0 disk reads for unique-sized files)
///   2. 8 KiB edge BLAKE3 fingerprint (first 4 KiB + last 4 KiB) in parallel via Rayon
///   3. Full streaming BLAKE3 hash ONLY for files colliding on both size and edge fingerprint
pub fn find_exact_duplicates(files: &[ScannedFile]) -> (Vec<DuplicateGroup>, u64) {
    let outcome = find_exact_duplicates_detailed(files);
    (outcome.groups, outcome.bytes_read)
}

/// Detailed 3-stage deduplicator returning full funnel telemetry alongside duplicate groups.
pub fn find_exact_duplicates_detailed(files: &[ScannedFile]) -> DedupeOutcome {
    let bytes_read = AtomicU64::new(0);

    // Stage 1: Bucket by exact byte length (skip 0-byte files defensively)
    let mut size_buckets: BTreeMap<u64, Vec<&ScannedFile>> = BTreeMap::new();
    for file in files {
        if file.size > 0 {
            size_buckets.entry(file.size).or_default().push(file);
        }
    }

    let stage2_candidates: Vec<&ScannedFile> = size_buckets
        .into_values()
        .filter(|bucket| bucket.len() >= 2)
        .flatten()
        .collect();

    let stage1_size_candidates = stage2_candidates.len();
    if stage2_candidates.is_empty() {
        return DedupeOutcome::default();
    }

    // Stage 2: Parallel edge fingerprinting (or single-pass full hash for <= 8 KiB files)
    let stage2_results: Vec<(&ScannedFile, Stage2Digest)> = stage2_candidates
        .par_iter()
        .filter_map(|file| {
            compute_stage2_digest(file, &bytes_read)
                .ok()
                .map(|digest| (*file, digest))
        })
        .collect();

    let mut verified_full_buckets: BTreeMap<(u64, String), Vec<&ScannedFile>> = BTreeMap::new();
    let mut edge_buckets: BTreeMap<(u64, [u8; 32]), Vec<&ScannedFile>> = BTreeMap::new();

    for (file, digest) in stage2_results {
        match digest {
            Stage2Digest::Full(hex) => {
                verified_full_buckets
                    .entry((file.size, hex))
                    .or_default()
                    .push(file);
            }
            Stage2Digest::Edge(edge_bytes) => {
                edge_buckets
                    .entry((file.size, edge_bytes))
                    .or_default()
                    .push(file);
            }
        }
    }

    // Stage 3: Full streaming BLAKE3 only for edge-colliding files > 8 KiB
    let stage3_candidates: Vec<&ScannedFile> = edge_buckets
        .into_values()
        .filter(|bucket| bucket.len() >= 2)
        .flatten()
        .collect();
    let stage2_edge_candidates = stage3_candidates.len();

    let stage3_results: Vec<(&ScannedFile, String)> = stage3_candidates
        .par_iter()
        .filter_map(|file| match hash_file_blake3(&file.path) {
            Ok((hex, actual_len)) => {
                bytes_read.fetch_add(actual_len, Ordering::Relaxed);
                // Guard against files modified/truncated concurrently during scan
                if actual_len == file.size {
                    Some((*file, hex))
                } else {
                    None
                }
            }
            Err(_) => None,
        })
        .collect();
    let stage3_full_hashed = stage3_results.len();

    for (file, hex) in stage3_results {
        verified_full_buckets
            .entry((file.size, hex))
            .or_default()
            .push(file);
    }

    // Build deterministic DuplicateGroups with smart Keeper selection
    let mut groups: Vec<DuplicateGroup> = verified_full_buckets
        .into_iter()
        .filter(|(_, bucket)| bucket.len() >= 2)
        .map(|((file_size, blake3_hash), mut bucket)| {
            bucket.sort_by(|a, b| keeper_sort_key(a).cmp(&keeper_sort_key(b)));
            let keeper = bucket[0].clone();
            let duplicates: Vec<ScannedFile> = bucket[1..].iter().map(|f| (*f).clone()).collect();
            let reclaimable_bytes = file_size.saturating_mul(duplicates.len() as u64);

            DuplicateGroup {
                blake3_hash,
                file_size,
                keeper,
                duplicates,
                reclaimable_bytes,
            }
        })
        .collect();

    // Highest space savings first; deterministic tie-breaker by keeper relative path
    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.keeper.rel_path.cmp(&b.keeper.rel_path))
    });

    DedupeOutcome {
        groups,
        bytes_read: bytes_read.load(Ordering::Relaxed),
        stage1_size_candidates,
        stage2_edge_candidates,
        stage3_full_hashed,
    }
}

fn compute_stage2_digest(
    file: &ScannedFile,
    bytes_counter: &AtomicU64,
) -> io::Result<Stage2Digest> {
    let mut f = File::open(&file.path)?;

    if file.size <= SMALL_FILE_THRESHOLD {
        let mut buf = Vec::with_capacity(file.size as usize);
        let n = f.read_to_end(&mut buf)? as u64;
        bytes_counter.fetch_add(n, Ordering::Relaxed);
        if n != file.size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "File size changed during scan",
            ));
        }
        let hex = blake3::hash(&buf).to_hex().to_string();
        return Ok(Stage2Digest::Full(hex));
    }

    let mut head = [0u8; EDGE_CHUNK_SIZE];
    f.read_exact(&mut head)?;

    f.seek(SeekFrom::End(-(EDGE_CHUNK_SIZE as i64)))?;
    let mut tail = [0u8; EDGE_CHUNK_SIZE];
    f.read_exact(&mut tail)?;

    bytes_counter.fetch_add((EDGE_CHUNK_SIZE * 2) as u64, Ordering::Relaxed);

    let mut hasher = blake3::Hasher::new();
    hasher.update(&file.size.to_le_bytes());
    hasher.update(&head);
    hasher.update(&tail);

    Ok(Stage2Digest::Edge(*hasher.finalize().as_bytes()))
}

/// Lower tuple values are preferred as the "keeper" (original clean file to keep).
fn keeper_sort_key(file: &ScannedFile) -> (u8, usize, usize, i64, &Path) {
    let stem = Path::new(&file.file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&file.file_name);

    let copy_penalty = if looks_like_copy_name(stem) { 1 } else { 0 };
    (
        copy_penalty,
        file.depth,
        stem.len(),
        file.modified_unix_secs,
        file.rel_path.as_path(),
    )
}

/// Detects OS/browser auto-numbered duplicate suffixes like `invoice (1)`, `Copy of notes`, `photo - Copy`.
pub fn looks_like_copy_name(stem: &str) -> bool {
    let lower = stem.trim().to_ascii_lowercase();

    if lower.starts_with("copy of ")
        || lower.ends_with(" - copy")
        || lower.ends_with("_copy")
        || lower.ends_with(" copy")
        || lower.contains(" - copy (")
    {
        return true;
    }

    // Browser duplicate suffix pattern: `filename (1)`, `filename (23)`
    if let Some(without_close) = lower.strip_suffix(')') {
        if let Some((before_paren, inside)) = without_close.rsplit_once('(') {
            if !before_paren.is_empty()
                && !inside.is_empty()
                && inside.chars().all(|c| c.is_ascii_digit())
            {
                return true;
            }
        }
    }

    false
}
