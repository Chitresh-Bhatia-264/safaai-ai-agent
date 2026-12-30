# Deploying Safaai in an Organisation

This guide is for IT, security and endpoint teams evaluating Safaai for managed Windows, macOS and Linux
fleets. For vulnerability reporting and the security model, see [`SECURITY.md`](../SECURITY.md).

## 1. What Safaai does (and does not do)

| Does | Does not |
| :-- | :-- |
| Scans a folder the **user** chooses (e.g. `Downloads`) | Touch OS folders, Program Files, AppData, `/usr`, `/etc`, … (refused by prefix and by real path) |
| Moves duplicates / stale installers / rebuildable caches to a private quarantine | Permanently delete anything (expired quarantine goes to the OS Recycle Bin / Trash) |
| Compresses unique files losslessly (NTFS WOF/LZNT1, or verified `.zip` elsewhere) | Re-encode media or change file contents |
| Reads up to 96 KiB of opaque PDF/DOCX/TXT files locally to suggest a folder | Make outbound network connections or send telemetry |
| Optionally serves a dashboard on `127.0.0.1` (`safaai ui`) | Listen on any external interface |
| Keeps an undo journal per folder in per-user app data | Need admin rights — it refuses file changes when elevated |

## 2. Install & verify

1. Download the release assets and `SHA256SUMS.txt` from GitHub Releases.
2. Verify integrity and provenance before distributing internally:
   ```bash
   sha256sum -c SHA256SUMS.txt --ignore-missing
   gh attestation verify safaai.exe --repo Chitresh-Bhatia-264/safaai-ai-agent
   ```
3. Import the CycloneDX SBOM (`*.cdx.json`) into your software-composition tooling (e.g. Dependency-Track).
4. Distribute the single binary with your usual tooling (Intune, SCCM, Jamf, Ansible). No installer, no
   services, no registry keys, no drivers.

**Code signing:** the release pipeline signs `safaai.exe` with Authenticode when the repository secrets
`WINDOWS_SIGNING_CERT_BASE64` / `WINDOWS_SIGNING_CERT_PASSWORD` are configured. Unsigned builds trigger
SmartScreen; organisations can alternatively re-sign with an internal code-signing certificate.

## 3. Endpoint protection (EDR / AV) allow-listing

Safaai's behaviour — bulk file moves, `DeviceIoControl` NTFS compression, writing a vault at a secondary
drive root — can resemble ransomware heuristics. Recommended allow-listing:

- **By signer** (preferred) or **by SHA-256** from `SHA256SUMS.txt`.
- Expected write locations:
  - the user-chosen target folder,
  - `%LOCALAPPDATA%\Safaai\` (Windows) or `~/.safaai/` (macOS/Linux): journals + same-drive quarantine,
  - `<Drive>:\.safaai_vault\` (same-drive vault for folders on secondary drives),
  - `<Drive>:\.safaai_quarantine_vault\` (only when the target drive has < 10 GiB free and another fixed
    drive has ≥ 15 GiB free),
  - the OS Recycle Bin / Trash (`--free-space` on single-drive machines, and `purge --apply`).
- Safaai never writes to system folders and never makes outbound connections. The only exceptions to
  "no sockets, no child processes" are in `safaai ui`: it listens on `127.0.0.1` (random port unless
  `--port` is given) and launches the default browser once (`--no-open` prints the link instead).

## 3a. The `safaai ui` dashboard

- Loopback only (`127.0.0.1`); each launch generates a 256-bit random token, passed to the browser in the
  URL fragment (never sent over the network) and required as an `X-Safaai-Token` header on every API call.
- Requests with a foreign `Host` (DNS rebinding) or `Origin` (cross-site) header are refused; the API only
  accepts `POST` with `application/json`, so plain HTML forms from other sites cannot reach it.
- Static assets are embedded in the binary and served with a strict Content-Security-Policy; nothing is
  loaded from the internet, so the dashboard works fully offline.
- The same elevation rule applies: run it as the end user. Apply and undo are disabled when elevated.

## 4. Privileges

- Run as the **end user**, not as Administrator/root. File-changing commands (`clean --apply`, `tui`,
  `undo`, `purge --apply`, and the interactive wizard) refuse to run elevated unless `--allow-elevated`
  is passed. Do not deploy wrappers that add this flag.
- Vault folders are created with an owner-only ACL (Windows: current user + SYSTEM + Administrators,
  non-inherited; Unix: mode `0700`). A pre-existing vault that is a symlink/junction or owned by another
  account is never used.

## 5. Data handling & privacy

- **No data leaves the device.** The binary contains no outbound network code; the optional dashboard
  only talks to the browser on the same machine over `127.0.0.1`.
- The content peek reads at most 96 KiB of PDF/DOCX/TXT-like files whose names are opaque (e.g.
  `10144.pdf`) and only matches a fixed keyword list (billing, career, academic, identity). Extracted text
  is kept in memory only; the plan may record the matched keywords (e.g. `invoice`, `gst`).
- Journals store file **paths**, sizes and BLAKE3 digests — not contents — in per-user app data.
- Quarantined files stay on the device for the retention period (default 30 days), then move to the
  OS Recycle Bin / Trash via `safaai purge --apply`.

## 6. Recovery

- `safaai undo <folder>` restores the latest run; `safaai history <folder>` lists runs; `--run <id>`
  targets a specific one.
- Items sent to the OS Recycle Bin (`--free-space` on single-drive machines) are journaled and restored by
  `undo` on Windows and Linux. On macOS use Finder → *Put Back*.
- Undo refuses any journal entry that points outside the folder or its quarantine, and leaves a quarantined
  copy in place (with a warning) if its size or BLAKE3 digest no longer matches.

## 7. Known limitations

- On Linux, file names that are not valid UTF-8 (rare) are stored lossily in the journal, so undo may
  restore such a file under a name with the invalid bytes replaced.
- The Recycle Bin / Trash lives on the same drive: `--free-space` without a second drive only frees space
  once the Recycle Bin is emptied (Safaai tells the user this explicitly).
- Undo for runs made by Safaai < 0.4 whose journal lived *inside* the target folder is intentionally not
  supported (that file could be planted by an attacker).
