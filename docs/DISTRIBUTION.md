# Distributing Safaai (private source, public binaries)

Goal: companies can find, verify and deploy Safaai for free, while the source code stays private.

```
private repo  safaai-ai-agent  (source, CI, release workflow)
      │  tag vX.Y.Z → builds, tests, signs (Sigstore), verifies
      ▼
public repo   safaai            (README, docs, LICENSE, releases — no code)
      │
      ├── GitHub Releases  → direct download + checksums + signatures + SBOM
      ├── winget           → `winget install ChitreshBhatia.Safaai`
      └── Microsoft Store  → signed by Microsoft, deployable through Intune
```

Do the steps **in this order** so downloads never go dark.

## 1. Connect the private source repo to the public showcase repo

1. Create a **fine-grained personal access token**: GitHub → *Settings → Developer settings →
   Fine-grained tokens → Generate new token*.
   - Resource owner: your account. Repository access: **Only select repositories → `safaai`**.
   - Permissions: **Contents: Read and write** (nothing else). Expiry: up to 1 year (set a reminder).
2. In the **source** repo (`safaai-ai-agent`) → *Settings → Secrets and variables → Actions*:
   - Secret `SHOWCASE_TOKEN` = the token.
   - Variable `SHOWCASE_REPO` = `Chitresh-Bhatia-264/safaai`.
3. Tag a release (`git tag -a v0.5.0 -m ... && git push origin v0.5.0`). The release workflow builds,
   signs and verifies everything, then publishes it to the **showcase** repo.
4. Check the release appears on `https://github.com/Chitresh-Bhatia-264/safaai/releases`.

## 2. Make the source repo private

Only after step 1 works: source repo → *Settings → General → Danger Zone → Change visibility →
Private*. From then on:

- Releases keep publishing to the public showcase repo.
- Provenance stays verifiable with **Sigstore** (`cosign verify-blob`, see `SECURITY.md`). GitHub's own
  `gh attestation verify` stops working for new releases (GitHub stores attestations for public repos
  only). The Sigstore transparency log records the repository name and workflow, never the code.
- The old public v0.4.1 release in the source repo is no longer downloadable by outsiders; point people to
  the showcase repo.

## 3. Microsoft Store (free, signed by Microsoft, Intune-deployable)

1. Register at **Partner Center** (`https://partner.microsoft.com/dashboard`) as an individual developer.
   Microsoft has made individual registration free; confirm on the sign-up page.
2. *Apps and games → New product → MSIX or PWA app*, reserve the name **Safaai**.
3. *Product management → Product identity*: copy **Package/Identity/Name**, **Package/Identity/Publisher**
   and **PublisherDisplayName** into source repo **variables**:
   `MSIX_IDENTITY_NAME`, `MSIX_PUBLISHER`, `MSIX_PUBLISHER_DISPLAY_NAME`.
4. Run a release. Download the `store-package` artifact (`Safaai_X.Y.Z.0_x64_store.msix`) from the
   workflow run.
5. Create a submission: upload the `.msix`, add screenshots of the dashboard, description, privacy policy
   (Safaai collects no data — say so), and in *Restricted capabilities* explain `runFullTrust`:
   "Desktop disk-cleanup tool that reads and moves files in folders the user selects."
6. Microsoft certifies and **signs** the package. Users install from the Store with no SmartScreen
   warning; IT teams deploy it with **Intune → Apps → Microsoft Store app (new)**.

## 4. winget (Windows Package Manager)

Templates live in `packaging/winget/`. Easiest path, once a showcase release exists:

```powershell
winget install Microsoft.WingetCreate
wingetcreate new https://github.com/Chitresh-Bhatia-264/safaai/releases/download/v0.5.0/safaai-windows-x86_64.zip
```

`wingetcreate` fills in the hash, asks for details (use the templates' text) and opens a pull request to
`microsoft/winget-pkgs` from your GitHub account. After approval: `winget install ChitreshBhatia.Safaai`.
For later versions: `wingetcreate update ChitreshBhatia.Safaai -v X.Y.Z -u <zip url> --submit`.

## 5. Where companies discover it (free)

- **LinkedIn**: a 60-second dashboard demo; lead with "the cleaner that proves it lost nothing".
- **Product Hunt** launch and **Hacker News "Show HN"** post linking the showcase repo.
- **GitHub Pages** site from the showcase repo (*Settings → Pages → Deploy from branch → main /docs*).
