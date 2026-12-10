# Building Native Tauri 2 (~10 MB) Windows & Universal macOS Installers

Your repository includes both:
1. **Electron + NSIS Windows Installer** (`release/NetworkFirewallSetup.exe`) — already built and tested on this machine.
2. **Tauri 2 + Rust Native Core (`src-tauri/`)** + **GitHub Actions CI/CD (`.github/workflows/release.yml`)** — builds the ultra-lightweight **~10 MB Windows EXE/MSI** (~45 MB RAM) AND the **Universal macOS `.dmg` & `.app`** (Apple Silicon + Intel) automatically in the cloud!

## 4-Step Automated Cloud Build (Zero Local Rust/Xcode Needed)

```bash
cd network-firewall
git init
git add .
git commit -m "Release Network Firewall v1.0.0"
git tag v1.0.0
git remote add origin https://github.com/<YOUR-USERNAME>/network-firewall.git
git push -u origin main --tags
```

GitHub Actions (`.github/workflows/release.yml`) will automatically:
1. Run `npm run lint` (`tsc --noEmit`) & `npm test` (`vitest run`)
2. Run `cargo test --verbose` on both `windows-latest` and `macos-latest` (EICAR detection, Quarantine/Restore, Cleanup Safety Guardrails, SQLite persistence, License HMAC, ARP parser)
3. Build & attach to a GitHub Release draft:
   - **`NetworkFirewallSetup.exe`** (Windows x64 NSIS, ~10 MB native WebView2)
   - **`NetworkFirewall.msi`** (Windows x64 WiX MSI)
   - **`NetworkFirewall_universal.dmg`** & **`NetworkFirewall.app`** (macOS 14/15/26 Universal Apple Silicon + Intel)

## Optional Code Signing Secrets (GitHub Repository Settings → Secrets)
- **macOS Notarization:** `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`
- **Windows Authenticode:** Configure `bundle.windows.certificateThumbprint` in `src-tauri/tauri.conf.json`.
