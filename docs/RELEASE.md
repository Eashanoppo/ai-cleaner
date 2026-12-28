# Release & Code Signing Guide — AI-Cleaner

Every public release binary must be signed, verified, accompanied by checksums and a CycloneDX SBOM, and submitted for AV/EDR false-positive review prior to distribution.

> **Reality note:** In the current development environment, no EV certificate, Apple Developer ID credentials, `minisign` private key, or `signtool` / `cargo-deny` / `cargo-audit` / `cargo-cyclonedx` binaries are installed. No binary built here is signed. The exact commands below are the authoritative CI/release procedure once signing secrets are provisioned.

## 1. Prerequisites
- Repository name: `ai-cleaner` (all release artifacts and checksums publish under the `ai-cleaner` product name; existing clones of the retired repository URL redirect automatically via GitHub).
- Release artifact naming:
  - CLI binary: `ai-cleaner` (Windows: `ai-cleaner.exe`)
  - Daemon binary: `ai-cleaner-daemon` (Windows: `ai-cleaner-daemon.exe`)
  - Desktop shell & installers: `ai-cleaner-desktop` (Windows: `ai-cleaner-desktop.exe`, `AI-Cleaner_<version>_<arch>.msi`; macOS: `AI-Cleaner.app`, `AI-Cleaner.dmg`; Linux: `ai-cleaner-desktop*.AppImage`)
  - Metadata & SBOM: `SHA256SUMS`, `SHA256SUMS.minisig`, `ai-cleaner.cdx.json`
- Pinned toolchain from `rust-toolchain.toml` (`cargo build --release --locked`).
- Secrets stored exclusively in CI protected environments / hardware tokens (never committed to git):
  - Windows EV certificate (HSM / Azure Trusted Signing / SafeNet token)
  - Apple Developer ID Application certificate + App Store Connect API key / app-specific password
  - `minisign` secret key for Linux detached signatures
  - Tauri updater signing private key (matching pinned pubkey in `gui/src-tauri/tauri.conf.json` once issued)

## 2. Windows — Authenticode EV Signing
Sign every `.exe`, `.msi`, and updater archive artifact. CI fails immediately if any release artifact lacks a valid Authenticode signature.

```powershell
# Sign CLI, daemon, desktop binary, and MSI installer
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a `
  target\release\ai-cleaner.exe `
  target\release\ai-cleaner-daemon.exe `
  gui\src-tauri\target\release\ai-cleaner-desktop.exe `
  gui\src-tauri\target\release\bundle\msi\AI-Cleaner_*.msi

# Verify signatures (CI gate — non-zero exit fails the release)
signtool verify /pa /all target\release\ai-cleaner.exe
signtool verify /pa /all target\release\ai-cleaner-daemon.exe
signtool verify /pa /all gui\src-tauri\target\release\ai-cleaner-desktop.exe
signtool verify /pa /all gui\src-tauri\target\release\bundle\msi\AI-Cleaner_*.msi
```

## 3. macOS — Developer ID, Notarization & Stapling
```bash
# Build & sign universal or target-arch bundle
codesign --force --options runtime --timestamp \
  --sign "Developer ID Application: <LEGAL NAME> (<TEAM_ID>)" \
  target/release/ai-cleaner target/release/ai-cleaner-daemon \
  "gui/src-tauri/target/release/bundle/macos/AI-Cleaner.app"

# Submit for notarization and wait for Apple verdict
xcrun notarytool submit "gui/src-tauri/target/release/bundle/dmg/AI-Cleaner.dmg" \
  --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
  --password "$APPLE_APP_SPECIFIC_PASSWORD" --wait

# Staple notarization ticket and verify Gatekeeper acceptance
xcrun stapler staple "gui/src-tauri/target/release/bundle/dmg/AI-Cleaner.dmg"
spctl --assess --type open --context context:primary-signature --verbose \
  "gui/src-tauri/target/release/bundle/dmg/AI-Cleaner.dmg"
```

## 4. Linux — Reproducible Build, minisign & SHA256SUMS
```bash
# Locked, reproducible release build
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" \
RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src" \
  cargo build --release --locked

# Generate checksums and detached minisign signatures
sha256sum ai-cleaner ai-cleaner-daemon ai-cleaner-desktop*.AppImage > SHA256SUMS
minisign -Sm SHA256SUMS -s "$MINISIGN_SECRET_KEY"
minisign -Sm ai-cleaner -s "$MINISIGN_SECRET_KEY"
minisign -Sm ai-cleaner-daemon -s "$MINISIGN_SECRET_KEY"

# Verify
sha256sum -c SHA256SUMS
minisign -Vm SHA256SUMS -P "$MINISIGN_PUBLIC_KEY"
```

## 5. AV / EDR False-Positive Review (Microsoft Security Intelligence)
Submit every release build (EXE + MSI) to [Microsoft Security Intelligence file submission](https://www.microsoft.com/en-us/wdsi/filesubmission) as a software developer false-positive review **before** launch and on every subsequent release.

| Version | Artifact | SHA-256 | Submitted Date | Submission ID | Outcome |
| --- | --- | --- | --- | --- | --- |
| *(none submitted yet)* | — | — | — | — | Pending release signing |

## 6. CycloneDX SBOM Generation
```bash
cargo install cargo-cyclonedx --locked
cargo cyclonedx --format json --output-file ai-cleaner.cdx.json
```
Attach `ai-cleaner.cdx.json` to every GitHub Release alongside `SHA256SUMS` and `.minisig` signatures.

## 7. Signed Tauri Auto-Update Policy
- Auto-update MUST remain disabled until a real HTTPS release endpoint and a pinned minisign public key are configured in `gui/src-tauri/tauri.conf.json`.
- Generate the real updater keypair offline via `npx tauri signer generate -w ~/.tauri/ai-cleaner.key`.
- Refuse any unsigned or mismatched update artifact.
- Expose update channel selection (e.g., `stable` / `disabled`).
- **Never** install silently: always display the changelog and require explicit user confirmation.
- The desktop app and CLI remain fully functional offline forever.
