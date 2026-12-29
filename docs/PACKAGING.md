# Packaging & Distribution — AI-Cleaner

AI-Cleaner releases are distributed via GitHub Releases, `cargo-binstall`, WinGet, and Homebrew.

## 1. `cargo-binstall`
`crates/cli/Cargo.toml` defines `[package.metadata.binstall]` pointing directly at the release archives produced by `.github/workflows/release.yml`:

```bash
cargo binstall ai-cleaner-cli
```

Archive naming convention:
- Windows (`x86_64-pc-windows-msvc`): `ai-cleaner-v<version>-x86_64-pc-windows-msvc.zip`
- Linux (`x86_64-unknown-linux-gnu`): `ai-cleaner-v<version>-x86_64-unknown-linux-gnu.tar.gz`
- macOS ARM64 (`aarch64-apple-darwin`): `ai-cleaner-v<version>-aarch64-apple-darwin.tar.gz`
- macOS Intel (`x86_64-apple-darwin`): `ai-cleaner-v<version>-x86_64-apple-darwin.tar.gz`

## 2. Populating SHA-256 Hashes on Release
Every tagged release publishes `SHA256SUMS.txt` alongside the archives:
`https://github.com/Eashanoppo/ai-cleaner/releases/download/v<VERSION>/SHA256SUMS.txt`

Download `SHA256SUMS.txt` (and verify its `minisign` signature if enabled), then copy the exact uppercase/lowercase 64-character hex SHA-256 digest for each target archive into the WinGet manifest and Homebrew formula below before opening a PR to `microsoft/winget-pkgs` or your Homebrew tap.

## 3. WinGet Manifest Template (`Eashanoppo.AICleaner.installer.yaml`)
```yaml
PackageIdentifier: Eashanoppo.AICleaner
PackageVersion: 0.1.0-alpha
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: ai-cleaner.exe
    PortableCommandAlias: ai-cleaner
  - RelativeFilePath: ai-cleaner-daemon.exe
    PortableCommandAlias: ai-cleaner-daemon
Installers:
  - Architecture: x64
    InstallerUrl: https://github.com/Eashanoppo/ai-cleaner/releases/download/v0.1.0-alpha/ai-cleaner-v0.1.0-alpha-x86_64-pc-windows-msvc.zip
    InstallerSha256: <SHA256_FROM_SHA256SUMS_TXT>
ManifestType: installer
ManifestVersion: 1.6.0
```

## 4. Homebrew Formula Template (`Formula/ai-cleaner.rb`)
```ruby
class AiCleaner < Formula
  desc "Safe, local-first disk, dependency, port, and Git hygiene CLI and daemon"
  homepage "https://github.com/Eashanoppo/ai-cleaner"
  version "0.1.0-alpha"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Eashanoppo/ai-cleaner/releases/download/v#{version}/ai-cleaner-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "<ARM64_SHA256_FROM_SHA256SUMS_TXT>"
    else
      url "https://github.com/Eashanoppo/ai-cleaner/releases/download/v#{version}/ai-cleaner-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "<X64_MACOS_SHA256_FROM_SHA256SUMS_TXT>"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/Eashanoppo/ai-cleaner/releases/download/v#{version}/ai-cleaner-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "<LINUX_X64_SHA256_FROM_SHA256SUMS_TXT>"
    end
  end

  def install
    bin.install "ai-cleaner"
    bin.install "ai-cleaner-daemon"
  end

  test do
    assert_match "ai-cleaner", shell_output("#{bin}/ai-cleaner --version")
  end
end
```
