# Changelog

All notable changes to Safaai are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.4.0] — Unreleased

Security & data-safety release. **Upgrading from 0.3.x is strongly recommended.**

### Highlights — what makes Safaai different
- **Cleanup Receipts.** Every run is sealed into a BLAKE3 hash-chained receipt of exactly what moved,
  where, and its fingerprint. `safaai receipt` exports Markdown/JSON, `safaai verify-receipt` detects any
  edit, and the dashboard offers **Download receipt** on every run. Journals edited after sealing are
  reported as **MODIFIED**.
- **IT policy (`policy.toml`).** Restrict-only, fail-closed machine policy enforced inside the engine:
  allowed/denied folders, minimum retention, per-engine switches, run-size cap, forced re-hashing,
  dashboard switch, and automatic receipt copies to an audit share. `safaai policy` shows what is in force.
- **Dashboard:** folder browser (no more pasting paths; protected folders are marked), receipt downloads,
  *Managed by your organization* banner, and free-space mode locked when policy forbids it.
- Honest wording: "Content AI" is now described as on-device, keyword-based content sorting.

### Security
- **Undo journals can no longer be weaponised.** A journal planted inside the target folder is ignored;
  undo and purge only replay runs whose paths stay inside the target folder and Safaai's own quarantine.
- **Protected locations are enforced by prefix and by real path.** `C:\Program Files\*`, `C:\Windows\*`,
  `ProgramData`, `AppData`, `/usr`, `/etc`, `/var`, … are refused, and symlinks/junctions can no longer be
  used to reach them.
- **Quarantine vaults are private.** Vaults get an owner-only ACL (Windows) / mode `0700` (Unix), and a
  pre-planted linked or foreign-owned vault is never used.
- **Tampered quarantine copies are not restored.** Undo re-checks size and BLAKE3 first.
- File-changing commands refuse to run as Administrator/root unless `--allow-elevated` is passed.

### Fixed
- Items sent to the OS Recycle Bin (`--free-space`, and caches during cross-drive evacuation) are now
  journaled and restored by `safaai undo` (Windows, Linux).
- `--free-space` no longer claims Recycle Bin moves free space immediately — the Recycle Bin is on the same
  drive; Safaai now says so and tells the user to empty it.
- A `.zip` is only treated as an already-extracted twin when **every** entry exists beside it with the same
  size and CRC32. Zips holding older or partial data are kept; unsafe entry names are never trusted.
- Duplicates are only removed after re-verifying that the copy being kept still exists and is identical.
- Copies and archives are fsynced before originals are removed (power-loss safety).
- Re-hash mismatches and NTFS-decompression failures are reported instead of being silently skipped or
  reported as success.

### Added
- **`safaai ui` — local web dashboard.** Scan a folder, filter and toggle every suggested change, choose
  Safe quarantine or Free space, apply, and undo from the result screen or the History drawer. Served from
  the binary on `127.0.0.1` with a per-launch token, Host/Origin checks, strict CSP and no remote resources;
  responsive light/dark design that works offline.
- CI: pull requests test Windows + Linux; macOS runs on `main` and releases (saves ~75% of Actions minutes
  on private repositories).
- `SECURITY.md`, `docs/ENTERPRISE.md`, this changelog.
- CI: `cargo-deny` (advisories, licenses, sources), SHA-pinned actions, least-privilege tokens, Dependabot.
- Releases: build-provenance attestations, CycloneDX SBOM, optional Authenticode signing, tests before build,
  no build cache.
- 11 new regression tests (`security_regressions.rs`, `data_safety_regressions.rs`, CLI guard test).

### Changed
- Undo of runs created by Safaai 0.1/0.2 whose journal lived inside the target folder is no longer
  supported (by design — that file could be planted).

## [0.3.0] — 2026-12-10

Initial public release.
