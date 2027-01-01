# Security Policy

Safaai moves, compresses and restores files on users' machines, so we treat any bug that could lose data,
touch files outside the folder a user chose, or expose quarantined files to other users as a security issue.

## Supported versions

| Version | Supported |
| :------ | :-------- |
| 0.4.x   | ✅ Security fixes |
| < 0.4   | ❌ Please upgrade (0.3.x has known critical issues fixed in 0.4.0) |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub: **Security → Report a vulnerability** on this repository
(GitHub Private Vulnerability Reporting). Include:

- the Safaai version (`safaai --version`) and OS,
- the exact command or TUI steps,
- a minimal folder layout or script that reproduces the problem, and
- what you expected versus what happened.

We aim to acknowledge reports within **3 business days**, share an assessment within **10 business days**,
and ship fixes for critical issues as fast as possible. Reporters are credited in the release notes
unless they ask not to be.

## Security model (summary)

| Guarantee | How it is enforced |
| :-- | :-- |
| Dry-run by default | Nothing changes on disk without `--apply` or an explicit confirmation. |
| Only the chosen folder is touched | Targets are validated by absolute **and** real (symlink/junction-resolved) path; OS, Program Files, AppData, `/usr`, `/etc`, … trees are refused by prefix; every planned action and every undo entry must stay inside the target. |
| Undo cannot be weaponised | Journals live in per-user app data, never inside the target. Undo/purge only replay runs whose quarantine location matches what Safaai itself creates and whose paths stay inside the target / quarantine. |
| Provable cleanups | Every run is sealed into a BLAKE3 hash-chained Cleanup Receipt; `safaai receipt` exports it and `safaai verify-receipt` detects any edit. |
| IT policy | A machine-wide, restrict-only, fail-closed `policy.toml` is enforced inside the engine for every interface (see `docs/ENTERPRISE.md`). |
| Quarantine is private | Vault folders are restricted to the current user (+SYSTEM/Administrators on Windows; mode 0700 on Unix). Pre-existing linked or foreign-owned vaults are never adopted. |
| No silent corruption | Undo re-checks size and BLAKE3 before restoring; zip compaction and cross-drive moves are hash-verified and fsynced before originals are removed. |
| No privilege escalation by accident | File-changing commands refuse to run as Administrator/root unless `--allow-elevated` is passed. |
| No network | The binary makes no outbound connections and sends no telemetry. The optional `safaai ui` dashboard listens on `127.0.0.1` only and requires a per-launch random token on every API call. |
| Dashboard can't be driven by websites | `safaai ui` rejects foreign `Host`/`Origin` headers (DNS rebinding, CSRF), requires `POST` + JSON + the token header, serves a strict CSP with no remote resources, and renders file names as text only. |

## Verifying releases

Every release (v0.5.0 and later) ships, for **every** file, a Sigstore signature bundle
(`<file>.sigstore.json`), plus `SHA256SUMS.txt`, a CycloneDX SBOM (`*.cdx.json`) and
`THIRD_PARTY_LICENSES.html`. The signature is made with a short-lived certificate that Sigstore only issues
to Safaai's official release workflow, and it is recorded in the public Rekor transparency log.

```bash
# 1. Provenance: signed by Safaai's release workflow, unmodified since (install: https://docs.sigstore.dev).
cosign verify-blob safaai.exe --bundle safaai.exe.sigstore.json \
  --certificate-identity-regexp "^https://github.com/Chitresh-Bhatia-264/safaai-ai-agent/\.github/workflows/release\.yml@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 2. Integrity: matches the published checksum.
sha256sum -c SHA256SUMS.txt --ignore-missing        # PowerShell: Get-FileHash safaai.exe
```

Provenance is **enforced, not best effort**: the release workflow runs that exact `cosign verify-blob`
check against every file *before* the release is published, and refuses to publish otherwise. If
verification ever fails for a file you downloaded, do not run it — report it privately as described above.
Releases v0.4.1 and earlier were verified with GitHub attestations instead (`gh attestation verify`).

CI runs `cargo-deny` (RustSec advisories, licenses, sources) on every change, and all GitHub Actions are
pinned to commit SHAs.
