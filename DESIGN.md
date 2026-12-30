# Safaai (`v0.4.0`) — Systems Engineering Design Document

> **Status**: Implemented & Verified (`38` automated unit, adversarial, security, data-safety and randomized fuzz tests)  
> **Crates**: `safaai-core` (engine library), `safaai-cli` (interactive wizard, styled CLI, and `ratatui` TUI)

---

## 1. Context & Problem Statement

Consumer `Downloads` and workspace directories routinely accumulate **20–100+ GB** of redundant artifacts: browser-duplicated files (`invoice (1).pdf`), already-extracted `.zip` archives sitting next to their extracted folders, superseded installer versions (`Setup-1.1.exe` vs `Setup-1.2.exe`), multi-gigabyte rebuildable build caches (`target/`, `node_modules/`), compressible cold data, and mysteriously named documents (`10144.pdf`, `scan_002.pdf`).

Users avoid cleaning these directories because existing utilities violate one of two requirements:
1. **Pure deduplicators** (`Czkawka`, `fclones`) leave loose clutter unorganized and lack a transactional, crash-safe 1-click rollback across heterogeneous operations.
2. **Folder organizers** (`LlamaFS`, Python scripts) shuffle files into subfolders while reclaiming **`0` bytes** of physical disk space.

**Safaai** combines **physical disk-space reclamation**, **bounded local document content intelligence**, and **transactional crash-safe rollback** in a single zero-cloud Rust binary.

---

## 2. Goals & Non-Goals

### Goals
- **Zero Permanent Data Loss**: `snapshot(before) == snapshot(undo(apply(before)))` across all file moves, quarantines, and lossless compressions.
- **Sub-Second to Few-Second Multi-GB Throughput**: Avoid reading file payloads whenever metadata or `8 KiB` edge fingerprints eliminate candidates.
- **Bounded `O(1)` Streaming Memory**: Peak process Working Set (`RSS`) remains `< 35 MB` regardless of whether the target folder is `500 MB` or `100 GB`.
- **Exact Physical Disk Accounting**: Measure real OS cluster-allocated bytes (`GetCompressedFileSizeW` on Windows) rather than naive logical `st_size`, and guarantee zero metadata bloat inside the target folder.
- **100% Local Privacy**: Zero network sockets, zero external API calls, zero telemetry.

### Non-Goals
- System-wide registry cleaning or modifying OS directories (`C:\Windows`, `Program Files`, `/usr`, `/etc` are hard-blocked).
- Destructive re-encoding of media (JPEG/MP4 transcoding is excluded because it breaks bit-exact `BLAKE3` Undo).

---

## 3. Core Safety Invariants

| Invariant | Enforcement Mechanism |
| :--- | :--- |
| **I1. Safe Default** | `ExecutionOptions::default()` sets `dry_run: true`. Disk mutations require explicit `--apply` or interactive confirmation. |
| **I2. Out-of-Band Metadata** | SQLite WAL journals and quarantine vaults live outside `<target_root>` (`%LOCALAPPDATA%\Safaai\` or `<Drive>:\.safaai_vault\`), preventing WAL frames from inflating target-folder `Size on disk`. |
| **I3. TOCTOU Modification Guard** | Every file's `(len, modified_unix_secs)` is re-verified via `symlink_metadata` immediately prior to mutation; modified files are skipped safely. |
| **I4. Write-Ahead Crash Recovery** | Every mutation writes a `status = 'pending'` row to SQLite (`journal_mode = WAL`, `synchronous = NORMAL`) *before* touching the filesystem, transitioning to `'applied'` only after completion. Interrupted runs (`status = 'applying'`) remain cleanly undoable in LIFO order. |
| **I5. Cloud & Reparse Shield** | `WalkDir` runs with `follow_links(false)`. Symlinks, NTFS junctions, and OneDrive/iCloud dehydrated placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `RECALL_ON_OPEN`, `OFFLINE`) are skipped at `0` bytes read so cloud hydration storms never trigger. |
| **I6. Portable-App & Project Shield** | Subdirectories containing `.git`, `Cargo.toml`, `package.json`, `.sln`, PyInstaller `_internal/`, or paired `.exe` + `.dll` binaries are protected from internal file scavenging. |

---

## 4. Pipeline Architecture & Key Trade-Offs

```mermaid
flowchart LR
    A["Safe WalkDir + Cloud/Reparse Shield"] --> B["3-Stage Parallel BLAKE3 Dedupe"]
    B --> C["Parallel ZIP Central-Dir Twin Engine"]
    C --> D["Canonical Version-Chain & Stale Classifier"]
    D --> E["Parallel DEFLATE Probe + On-Device Content Sorting"]
    E --> F["Deterministic CleanupPlan"]
    F --> G["SQLite WAL Executor / Cross-Drive Evacuator"]
```

### 4.1 Why Streaming `256 KiB` `ReadFile` Over `mmap`?
Memory-mapping (`mmap`) arbitrary user files in a filesystem cleaner is a well-known systems hazard: if another process truncates a mapped file concurrently—or if a removable USB/SMB volume disconnects mid-scan—the OS delivers `SIGBUS` (Unix) or `EXCEPTION_IN_PAGE_ERROR` (Windows), terminating the entire process in safe Rust.

Instead, Safaai uses a **3-stage funnel** with bounded `256 KiB` sequential `Read` buffers across Rayon worker threads:
1. **Stage 1 (Exact Byte Size)**: `O(N log N)` in-memory size bucketing eliminates ~70–90% of files with **`0` disk reads**.
2. **Stage 2 (`8 KiB` Edge Fingerprint)**: Parallel `first 4 KiB + last 4 KiB + u64_le(size)` `BLAKE3` probe eliminates same-size non-duplicates (e.g., fixed-size database shards or ISOs) while reading at most `8 KiB`. Files `<= 8 KiB` produce their full cryptographic hash in this single pass.
3. **Stage 3 (`256 KiB` Streaming `BLAKE3`)**: Only files colliding on both byte length and `8 KiB` edge digest undergo full cryptographic `BLAKE3` verification, returning `io::Error` gracefully on concurrent I/O faults instead of crashing.

### 4.2 Transparent Kernel `WOF LZX` vs `.zip` Compaction
- **On NTFS (Windows 10/11)**: Safaai invokes `DeviceIoControl` with `FSCTL_SET_EXTERNAL_BACKING` (`WOF_PROVIDER_FILE` / `FILE_PROVIDER_COMPRESSION_LZX`, falling back to `FSCTL_SET_COMPRESSION` `LZNT1`). Files keep their exact original filename and path, remain transparently readable by every application via `wof.sys`, and shrink physically on disk. If cluster-aligned `GetCompressedFileSizeW` does not strictly decrease, Safaai immediately reverts compression in-place.
- **On ExFAT / FAT32 / Non-NTFS**: Safaai writes a deflate `.zip`, re-reads and verifies the extracted stream's `BLAKE3` digest before removing the original, and restores + verifies the exact original bytes on `safaai undo`.

### 4.3 Cross-Volume Low-Space Evacuation
Same-volume `fs::rename` into a local quarantine is `O(1)` metadata-only, **but does not increase volume free space** until the 30-day quarantine expires. When the target drive is critically low (`< 10 GiB` free, e.g. `C:\`) and a secondary fixed volume has `>= 15 GiB` free (e.g. `E:\`), `QuarantineStrategy::SmartAuto` automatically evacuates quarantined payloads across drives using streaming copy + `BLAKE3` verification + source unlink—freeing gigabytes on `C:\` immediately while preserving 1-Click SQLite Undo.

### 4.4 Bounded On-Device Content Sorting (`content_ai.rs`, keyword rules — no ML model)
Files with opaque identifiers (`10144.pdf`, `Document_009.docx`, `scan_8812.txt`) fail filename heuristics. Before falling back to generic `Documents/`, Safaai performs a bounded (`<= 96 KiB`), pure-Rust in-memory peek:
- **PDF**: Parses literal text operators `( ... )` (including UTF-16BE `\xFE\xFF` strings) and inflates up to four `/FlateDecode` `stream...endstream` blocks (capped at `32 KiB` each via `flate2`) in sub-millisecond time.
- **DOCX**: Reads up to `32 KiB` of `word/document.xml` from the OOXML ZIP central directory and strips XML tags.
- **Precision Guard**: Requires `>= 2` distinct domain keyword hits and a strict margin over the runner-up category to prevent false-positive routing.

---

## 5. Verification & Threat Matrix

All 38 automated tests (`cargo test --workspace`) run hermetically offline:
- **Adversarial Filesystem Edge Cases (`edge_01`–`edge_18`)**: Unicode/Hinglish/emoji filenames, case-insensitive NTFS collisions (`Invoice.pdf` vs `invoice.pdf`), deceptive `"Copy of"` filenames with differing bytes, exact `8 KiB` / `64 KiB` chunk boundaries, read-only files, exclusive Win32 `share_mode(0)` locked handles, simulated mid-run power-loss recovery (`status = 'applying'`), PyInstaller `_internal` bundles, 10-cycle zero-bloat `Size on disk` verification, content-sorting `/FlateDecode` PDF + `.docx` classification, and Win32 `K32GetProcessMemoryInfo` Peak RSS verification.
- **Randomized Multi-Seed Fuzz Proof (`edge_19`)**: Generates 30 deterministic SplitMix64 random directory trees mixing all 6 action engines and asserts bit-for-bit tree equivalence (`tree_blake3(before) == tree_blake3(undo(apply(before)))`) on every seed.
