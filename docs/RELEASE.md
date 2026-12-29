# Release, Code Signing & Reputation Guide — AI-Cleaner

Every public release binary must be signed, verified against checksums and a CycloneDX SBOM, and validated for SmartScreen / Gatekeeper acceptance prior to wide announcement.

> **Reality note:** In the current local development environment, no Azure Trusted Signing account, Apple Developer ID credentials, `minisign` private key, `cargo-deny`, or `cargo-cyclonedx` binary is provisioned. No binary built locally is signed. The exact CI and verification procedures below are the authoritative release process once signing secrets are provisioned.

## 1. Prerequisites & Artifact Naming
- **Repository:** `https://github.com/Eashanoppo/ai-cleaner`
- **Release binaries (open-source CLI + daemon):**
  - `ai-cleaner-v<version>-x86_64-pc-windows-msvc.zip` (`ai-cleaner.exe`, `ai-cleaner-daemon.exe`, licenses, `README.md`)
  - `ai-cleaner-v<version>-x86_64-unknown-linux-gnu.tar.gz` (`ai-cleaner`, `ai-cleaner-daemon`, licenses, `README.md`)
  - `ai-cleaner-v<version>-aarch64-apple-darwin.tar.gz` (`ai-cleaner`, `ai-cleaner-daemon`, licenses, `README.md`)
  - `ai-cleaner-v<version>-x86_64-apple-darwin.tar.gz` (`ai-cleaner`, `ai-cleaner-daemon`, licenses, `README.md`)
- **Metadata & Attestation:** `SHA256SUMS.txt`, optional `SHA256SUMS.txt.minisig`, `ai-cleaner.cdx.json` (CycloneDX SBOM), and GitHub artifact build provenance (`actions/attest-build-provenance@v2`).
- **Desktop GUI installers:** Built and signed separately in the `ai-cleaner-desktop` repository.
- **Locked toolchain & build:** `cargo build --release --locked` using the toolchain pinned in `rust-toolchain.toml`.

## 2. Windows — Azure Trusted Signing & 2026 SmartScreen Reputation
Do **not** expect an Extended Validation certificate purchase to grant instant Microsoft Defender SmartScreen reputation. SmartScreen reputation is earned through consistent publisher identity, Microsoft Security Intelligence submission, clean-VM validation, and real-world distribution volume.

> **April 2026 SmartScreen Reputation Caveat:** New or low-volume publisher certificates may still trigger SmartScreen warnings on first download even when validly signed. Every Windows release must be validated on a clean Windows 11 VM **before** public announcement.

### CI Authenticode Signing (Azure Trusted Signing)
Use Azure Trusted Signing (`azure/trusted-signing-action@v0` with OIDC federated credentials — no long-lived static private keys in repo secrets):
- Endpoint, account name, and certificate profile are stored in protected CI environment variables (`AZURE_TRUSTED_SIGNING_ENDPOINT`, `AZURE_TRUSTED_SIGNING_ACCOUNT`, `AZURE_TRUSTED_SIGNING_PROFILE`).
- Sign every `.exe` and `.msi` artifact inside CI, then verify each signature immediately before packaging:

```powershell
# Verify Authenticode signature (CI gate — non-zero / non-Valid fails release)
foreach ($bin in @("ai-cleaner.exe", "ai-cleaner-daemon.exe")) {
  $sig = Get-AuthenticodeSignature -FilePath $bin
  if ($sig.Status -ne "Valid") {
    throw "Invalid Authenticode signature on $bin ($($sig.Status))"
  }
}
```

## 3. macOS — Developer ID, `notarytool` Notarization & Stapling
Configure Apple Developer ID Application credentials in protected CI secrets (`APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, and Developer ID `.p12` + passphrase):

```bash
# 1. Hardened-runtime codesign for CLI and daemon binaries (and .app/.dmg in desktop repo)
codesign --force --options runtime --timestamp \
  --sign "Developer ID Application: <LEGAL NAME> (<TEAM_ID>)" \
  target/release/ai-cleaner target/release/ai-cleaner-daemon

# 2. Submit zip/dmg for Apple notarization and wait for verdict
xcrun notarytool submit "ai-cleaner-${TAG}-aarch64-apple-darwin.zip" \
  --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
  --password "$APPLE_APP_SPECIFIC_PASSWORD" --wait

# 3. For .dmg / .pkg / .app containers (e.g. desktop installers), staple & verify Gatekeeper:
xcrun stapler staple "AI-Cleaner.dmg"
spctl --assess --type open --context context:primary-signature --verbose "AI-Cleaner.dmg"
```

## 4. All Platforms — `minisign`, `SHA256SUMS.txt` & Build Provenance
`.github/workflows/release.yml` generates `SHA256SUMS.txt` across every `.zip`, `.tar.gz`, and `ai-cleaner.cdx.json`, attaches GitHub build provenance via `actions/attest-build-provenance@v2`, and runs `minisign` when `secrets.MINISIGN_SECRET_KEY` is configured:

```bash
# Verify release checksums and detached minisign signature
sha256sum -c SHA256SUMS.txt
minisign -Vm SHA256SUMS.txt -P "$MINISIGN_PUBLIC_KEY"

# Verify GitHub build provenance attestation
gh attestation verify ai-cleaner-v0.1.0-alpha-x86_64-unknown-linux-gnu.tar.gz --owner Eashanoppo
```

## 5. CycloneDX SBOM Generation
```bash
cargo install cargo-cyclonedx --locked
cargo cyclonedx --manifest-path crates/cli/Cargo.toml --format json --locked
cp crates/cli/bom.json ai-cleaner.cdx.json
```

## 6. Mandatory Pre-Release Trust Checklist
Complete every step below before announcing any `beta` or stable `v1.0.0` release:

1. **Staged Rollout:** Ship `v0.1.0-alpha` (prerelease, early testers) -> `v0.1.0-beta` (signed artifacts, WDSI reviewed) -> `v1.0.0` (general availability).
2. **Microsoft WDSI Submission:** Submit every signed Windows `.exe` / `.msi` to [Microsoft Security Intelligence file submission](https://www.microsoft.com/en-us/wdsi/filesubmission) as a software developer false-positive review before public announcement and record the submission below:

| Version | Artifact | SHA-256 | Submitted Date | Submission ID | Outcome |
| --- | --- | --- | --- | --- | --- |
| *(none submitted yet)* | — | — | — | — | Pending Azure Trusted Signing setup |

3. **Clean Windows 11 VM SmartScreen Check:** Download the published release `.zip` / installer in a fresh Windows 11 VM (via Microsoft Edge / browser Mark-of-the-Web) and confirm Windows Defender SmartScreen accepts the publisher without blocking execution before announcing.
4. **macOS Gatekeeper Check:** Verify notarized binaries/installers on a clean macOS host with `spctl --assess` / Gatekeeper.
5. **Supply-Chain & Provenance Gate:** Confirm `supply-chain` (`cargo deny check advisories licenses bans sources --locked`), `SHA256SUMS.txt`, `ai-cleaner.cdx.json`, and `gh attestation verify` all pass on the tagged release.
