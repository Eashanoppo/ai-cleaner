# Antivirus / EDR Exclusions Guide — AI-Cleaner

AI-Cleaner scans large dependency trees (`node_modules`, `.venv`), computes BLAKE3 hashes, and creates hard links inside its content-addressed store. Real-time AV/EDR scanning of every stat and hard-link operation can significantly slow scans or trigger false-positive heuristics on unsigned development builds.

## Design Choices to Avoid Malware-Cluster Behavior
AI-Cleaner intentionally avoids behaviors associated with malware:
- **No hidden root-level directories** — store lives inside OS-standard data roots (`%ProgramData%\AI-Cleaner\store\<fs_id>\`, `$XDG_DATA_HOME/ai-cleaner/store/<fs_id>/`, or `~/Library/Application Support/AI-Cleaner/store/<fs_id>/`).
- **No `PATH` shims** — `env-setup` edits only documented shell profile variables (`npm_config_cache`, `PIP_CACHE_DIR`, `UV_CACHE_DIR`) with full revert tracking.
- **No writing into other users' profiles**.
- **No hidden persistence** — autostart is strictly opt-in via documented OS mechanisms (Task Scheduler, systemd user unit, LaunchAgent).
- **No network telemetry** — zero background outbound connections.

## Minimal Recommended Exclusions (Optional)
Only add exclusions if `ai-cleaner doctor` warns that scan throughput appears throttled by real-time scanning:

### Windows Defender
Exclude **only** the AI-Cleaner store and data directories — never exclude your entire drive or `Downloads`:
```powershell
Add-MpPreference -ExclusionPath "$env:ProgramData\AI-Cleaner\store"
Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\AI-Cleaner"
```
To remove these exclusions:
```powershell
Remove-MpPreference -ExclusionPath "$env:ProgramData\AI-Cleaner\store"
Remove-MpPreference -ExclusionPath "$env:LOCALAPPDATA\AI-Cleaner"
```

### Linux / macOS
Add the resolved store path shown by `ai-cleaner config` to your endpoint scanner's allowlist if real-time on-access scanning throttles BLAKE3 hashing.

## Verifying Integrity
If you suspect a false positive or tampering, verify release binaries against the published `SHA256SUMS`, detached `minisign` signature, or Authenticode signature described in `docs/RELEASE.md`.
