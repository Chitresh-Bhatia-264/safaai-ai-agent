#  Safaai (`safaai` v0.5.0)

> **"Laptop ki safai — bina kuch khoye."** The disk cleaner that can **prove** it lost nothing: every cleanup comes with a sealed, verifiable **Cleanup Receipt**, a 30-day undo, and IT-enforceable **policy**. 100% local, pure Rust, with a browser dashboard (`safaai ui`), CLI and TUI.

[![License: Proprietary (free to use)](https://img.shields.io/badge/license-proprietary%20%C2%B7%20free%20to%20use-cyan.svg)](./LICENSE)
[![Rust: 2021 Edition](https://img.shields.io/badge/rust-stable-orange.svg)](./Cargo.toml)
[![Privacy: 100% Local](https://img.shields.io/badge/privacy-zero%20network%20calls-brightgreen.svg)](./DESIGN.md)

---

## Why Safaai Exists

Most cleanup utilities solve only half the problem:

| Tool | Finds Duplicates | Frees Real Disk Space on Unique Files | Detects Extracted `.zip` Twins & Old Version Chains | Local Content-Peek (`10144.pdf` -> `Bills`) | Transactional 1-Click Undo Journal |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Czkawka / fclones** | Yes | No | No | No | No |
| **CompactGUI** (Windows) | No | Yes (`WOF LZX`) | No | No | No |
| **kondo / npkill** | No | Dev caches only | No | No | No |
| **LlamaFS / Organizers** | No | **0 MB freed** | No | Cloud / LLM | Fragile |
| **◆ Safaai (`v0.5.0`)** | **3-Stage `BLAKE3`** | **Kernel `WOF LZX` + Verified `.zip`** | **Yes** | **Bounded Local `PDF`/`DOCX`/`TXT` Peek** | **Out-of-Band `SQLite WAL` + LIFO Rollback** |

See [DESIGN.md](./DESIGN.md) for the full systems architecture, threat model, and kernel/filesystem trade-offs.

---

## What Makes Safaai Different

Other cleaners ask you to *trust* them. Safaai shows its work.

1. **Cleanup Receipts — proof, not promises.** When a cleanup finishes, Safaai *seals* it: every change
   (what moved, from where, to where, its size and BLAKE3 fingerprint) is folded into a hash chain whose
   root is stored in the journal. Export it any time:
   ```bat
   safaai receipt .\Downloads              :: human-readable Markdown
   safaai receipt .\Downloads --json --out r.json
   safaai verify-receipt r.json            :: any edit to the file is detected
   ```
   The dashboard has **Download receipt** on every run. If the journal is edited after sealing, the receipt
   says **MODIFIED** instead of *Verified*.
2. **Reclaims space without deleting your unique files.** Lossless NTFS compression (same filename, opens
   normally) and verified `.zip` compaction — not just duplicate removal.
3. **Built for IT from day one.** A machine-wide `policy.toml` (restrict-only, fail-closed) controls which
   folders and actions are allowed, minimum retention, forced re-hashing, and copies every receipt to an
   audit share. It is enforced inside the engine, so the CLI, TUI and dashboard all obey it. See
   [`docs/ENTERPRISE.md`](./docs/ENTERPRISE.md#8-it-policy-policytoml) and
   [`docs/policy.example.toml`](./docs/policy.example.toml).
4. **Undo you can rely on.** 30-day private quarantine, Recycle Bin restores, hash-verified restores, and
   refusal of any journal entry that points outside the folder.
5. **Local-first, no account.** No uploads, no telemetry; the dashboard runs on `127.0.0.1` from the same
   single binary.

---

## The 6-Engine Zero-Loss Pipeline

1. **3-Stage Parallel `BLAKE3` Deduplicator** (`Rayon`):
   - **Stage 1**: Exact byte-size bucketing (`0` disk reads for unique-sized files — eliminates 75–90% of files instantly).
   - **Stage 2**: Parallel `8 KiB` head+tail fingerprint (`first 4 KiB + last 4 KiB + size`).
   - **Stage 3**: Streaming `256 KiB` cryptographic `BLAKE3` (`ReadFile` over `mmap` for `SIGBUS` / truncation safety) + smart Keeper selection (keeps `resume_final.pdf` over `resume_final (1).pdf`).
2. **Parallel Extracted-Archive Twin Detector**:
   - Inspects `.zip` central directories in parallel (`< 1 ms`) to quarantine redundant `.zip` archives sitting next to their already-extracted sibling folders.
3. **Superseded Software Version-Chain Detector**:
   - Normalizes installer families (`CursorSetup-x64-1.1.0.exe` vs `CursorSetup-x64-1.2.0.exe`) so older builds are quarantined while keeping the newest release.
4. **Stale Package & Rebuildable Dev-Cache Radar**:
   - Quarantines root installers/archives older than 30 days (while protecting extracted apps & PyInstaller `_internal/` bundles) and detects rebuildable caches (`target/` next to `Cargo.toml`, `node_modules/`, `.next/`, `__pycache__/`).
5. **Lossless Physical Storage Compaction**:
   - **NTFS (Windows 10/11)**: Transparent Kernel `WOF LZX` compression (`DeviceIoControl` `FSCTL_SET_EXTERNAL_BACKING`) — files keep their exact original filename and shrink physically in Windows Explorer `Size on disk` (`GetCompressedFileSizeW` cluster-verified).
   - **ExFAT / FAT / Non-NTFS**: `BLAKE3` round-trip verified `.zip` compaction with bit-exact Undo decompression.
6. **Bounded `O(1)` On-Device Content Sorting (`content_ai.rs`)** — keyword rules, no cloud, no ML model:
   - Decodes mysterious filenames (`10144.pdf`, `Document_009.docx`, `scan_8812.txt`) locally in `< 1 ms` (`<= 96 KiB` read, `/FlateDecode` PDF stream inflation + OOXML `word/document.xml` extraction) into semantic folders (`Bills & Receipts`, `College Notes`, `Internship & Career`, `IDs & Certificates`, `Screenshots <YYYY>`) without sending a single byte over the network.

---

## Real-Life Benchmarks (`100% Read-Only`)

Reproduce on any folder on your own machine with `safaai bench "<folder>" --iterations 7 --markdown`.

### 1. Real User `Downloads` Workload (`36.53 GB`, NTFS NVMe)

| Metric | Measured Result |
| :--- | :--- |
| **Dataset** | **957 eligible files** (1,289 total seen) • **36.53 GB** |
| **Median Scan + Plan Time** | **6.65 s** (`Walk: 25.5 ms`) |
| **Effective Scan Throughput** | **5.48 GB/s** |
| **3-Stage `BLAKE3` I/O Eliminated** | **60.3%** physical disk bytes avoided (`956` files eliminated at `0` reads) |
| **Total Reclaimable Space Found** | **33.62 GB (92.03% of folder)** |
| **Breakdown** | `9.61 GB` exact `BLAKE3` duplicates • `236.33 MB` extracted `.zip` twins • `23.39 GB` stale root installers • `393.14 MB` lossless compaction across `82` unique files |

### 2. High-File-Count Mixed Clutter Benchmark (`2,500` files, ExFAT, 7 passes)

| Metric | Measured Result |
| :--- | :--- |
| **Dataset** | **2,500 eligible files** • **106.39 MB** |
| **Median Total Plan Latency** | **1,376.19 ms** (min `1,301.43 ms` • p95 `1,442.95 ms`) |
| **Pipeline Stage Split (Median)** | Walk: `449.80 ms` • 3-Stage `BLAKE3`: `184.80 ms` • ZIP-Twin: `0.98 ms` • Compress & content sorting: `612.67 ms` |
| **Throughput** | **1,817 files/sec** (`77.31 MB/s` effective • `64.41 MB/s` physical hashing read rate) |
| **3-Stage `BLAKE3` Funnel** | `2,500` eligible -> **`1,950` size-eliminated (`0` reads)** -> `550` edge-probed -> `357` full-streamed (**88.8% disk I/O saved**) |
| **Peak Process Memory (`RSS`)** | **34.95 MB** (`24.55 MB` current Working Set — `O(1)` bounded streaming) |
| **On-device content sorting** | **100 opaque `/FlateDecode` PDFs** (`10019.pdf`, ...) decoded locally into `Bills & Receipts` |

---

## Safety Guarantees

- **Dry-Run by Default**: `safaai scan` and `safaai clean` never touch disk unless `--apply` (or interactive confirmation) is given.
- **Only the Folder You Chose**: OS, Program Files, AppData, `/usr`, `/etc`, … are refused by prefix *and* by real path (symlinks/junctions can't sneak around it), and every action and undo entry must stay inside your folder.
- **Tamper-Proof Undo**: Journals live in per-user app data, never inside the folder; undo refuses entries that point anywhere else and won't restore a quarantined copy whose BLAKE3 no longer matches.
- **Private Quarantine**: Vault folders are locked to your account (owner-only ACL on Windows, `0700` on Unix). File-changing commands refuse to run as Administrator/root unless you pass `--allow-elevated`.
- **Zero In-Folder Metadata Bloat**: All SQLite WAL journals and 30-day quarantine vaults live out-of-band (`%LOCALAPPDATA%\Safaai\` / `<Drive>:\.safaai_vault\`), so your folder's Explorer `Size on disk` never grows across repeated cycles.
- **Cross-Drive Low-Space Evacuation**: When a target drive has `< 10 GiB` free (e.g. `C:\`) and a secondary fixed drive has `>= 15 GiB` free (e.g. `E:\`), Safaai evacuates quarantined items across volumes with `BLAKE3` verification—freeing `C:\` space immediately while keeping **1-Click Undo** intact.
- **Cloud, Symlink & Lock Shield**: Never follows symlinks/junctions; skips OneDrive/iCloud dehydrated placeholders (`RECALL_ON_DATA_ACCESS`), `.crdownload`/Office lock files, nested Git/Rust/Node projects, and exclusives locks without aborting the batch.
- **Honest Recycle Bin Mode**: On single-drive PCs `--free-space` sends clutter to the OS Recycle Bin. That bin lives on the same drive, so Safaai tells you to empty it to actually free the space — and `safaai undo` can restore those items until you do (Windows & Linux).
- **Content-Verified Zip Twins**: A `.zip` is only treated as redundant when *every* entry already exists beside it with the same size and CRC32.
- **Fuzz- & Attack-Tested Undo (`52` tests)**: 19 adversarial filesystem tests, a 30-seed randomized tree fuzzer asserting `tree_blake3(before) == tree_blake3(undo(apply(before)))`, plus security, data-safety, receipt and IT-policy regression suites (planted journals, junction bypasses, tampered quarantine, partial zip twins, Recycle Bin undo).

---

## Download Prebuilt Binary (No Rust Required)

Grab **`safaai.exe`** (Windows x64), **`safaai-macos-arm64.tar.gz`**, or **`safaai-linux-x86_64.tar.gz`** directly from [**GitHub Releases**](https://github.com/Chitresh-Bhatia-264/safaai-ai-agent/releases/latest):

1. Download **`safaai.exe`** (checksums in `SHA256SUMS.txt`; verify the Sigstore signature with `cosign verify-blob` as shown in [SECURITY.md](./SECURITY.md#verifying-releases)).
2. Run `safaai.exe` in Windows CMD / Terminal -> press **`1`** to preview/clean or **`3`** to benchmark any folder.
   *(Note: Because open-source binaries are not EV code-signed, Windows SmartScreen may show a first-run notice — click **More info -> Run anyway**.)*

---

## Quickstart (Windows CMD / PowerShell / macOS / Linux)

### Option 0 — The Safaai Dashboard (Recommended)

```bat
safaai ui
```

Opens a clean dashboard in your browser, served by the Safaai binary itself on `127.0.0.1` — no install,
no account, works offline. Paste a folder (or click **Downloads**), review every suggested change with
checkboxes and filters, pick **Safe quarantine** or **Free space**, apply, and undo from the result screen
or **History**. Add `--no-open` to just print the link, `--port 47800` to pin the port.

### Option 1 — Zero-Argument Interactive CLI Menu

Just run `safaai` (or `.\safaai.exe` in CMD), press **`1`** to scan/clean or **`3`** to benchmark, and paste any folder path:

```bat
safaai
```

### Option 2 — Direct CLI Subcommands

```bat
:: 1. Create a safe 100% isolated chaotic playground folder
safaai demo-seed .\demo-downloads

:: 2. Safe Dry-Run Preview (zero disk changes, exact Explorer Size-on-Disk diff)
safaai clean .\demo-downloads

:: 3. Launch Full-Screen Interactive Terminal UI (Space to toggle, 'a' to Apply, 'u' to Undo)
safaai tui .\demo-downloads

:: 4. Apply Plan & Free Disk Space (moves clutter to a spacious 2nd drive if C:\ is low,
::    otherwise to the Recycle Bin: empty it to reclaim the space)
safaai clean .\demo-downloads --apply --free-space

:: 5. 1-Command Byte-for-Byte Undo (restores, decompresses & pulls items back from the Recycle Bin)
safaai undo .\demo-downloads

:: 6. Run Read-Only Multi-Pass Benchmark (+ optional GitHub Markdown table)
safaai bench .\demo-downloads --iterations 7
safaai bench .\demo-downloads --iterations 7 --markdown
```

### Interactive TUI Hotkeys (`safaai tui`)

| Key | Action |
| :--- | :--- |
| `Tab` / `Shift+Tab` or `1`–`5` | Switch between Smart Tree, Duplicates, Stale Installers, All Moves & Undo Journal |
| `↑` / `↓` or `j` / `k` | Navigate folders, duplicate groups, or files |
| `Space` / `x` | Toggle current item/group (`Space`) or select/deselect all (`x`) |
| `a` | Open Apply confirmation modal -> execute selected moves |
| `u` | **1-Key Undo** (restores latest run or selected run in Journal tab) |
| `r` | Rescan folder live |
| `q` / `Esc` | Quit TUI |

---

## Security & Enterprise Deployment

- [`SECURITY.md`](./SECURITY.md) — security model and private vulnerability reporting.
- [`docs/ENTERPRISE.md`](./docs/ENTERPRISE.md) — verification, EDR allow-listing, privileges, data handling and recovery for IT teams.
- [`docs/DISTRIBUTION.md`](./docs/DISTRIBUTION.md) — Microsoft Store, winget and release publishing.
- [`CHANGELOG.md`](./CHANGELOG.md) — release notes.

Every release ships SHA-256 checksums, Sigstore signatures for every file, a CycloneDX SBOM and open-source license notices; CI enforces `cargo-deny` (RustSec advisories, licenses, sources) and SHA-pinned actions.

---

## Build & Verify From Source

```bat
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --locked
```

## License

Safaai is **proprietary software, free to use** for personal and internal business use under the
[Safaai EULA](./LICENSE). Copying, modifying, reverse engineering or redistributing it is not permitted.
Versions up to v0.4.1 were released under MIT and remain MIT for anyone who obtained them.
Third-party open-source components keep their own licenses (`THIRD_PARTY_LICENSES.html` in every release).
