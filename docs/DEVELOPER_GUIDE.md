# Network Firewall — Developer Guide

## Project Structure

```
network-firewall/
├── .github/workflows/release.yml   # Cross-platform CI/CD (Windows EXE/MSI + macOS Universal DMG/APP)
├── branding.json                   # Optional runtime white-label branding override
├── docs/                           # Developer, User, and Testing documentation
├── public/shield-icon.svg          # Vector shield emblem
├── scripts/
│   ├── build-windows.ps1           # Local Windows NSIS/MSI build script
│   └── build-macos.sh              # Local macOS Universal DMG/APP build script
├── src/                            # React 18 + TypeScript + Tailwind CSS frontend
│   ├── components/                 # Sidebar, CircularGauge, NetworkTopologyCanvas, AddDeviceModal
│   ├── lib/                        # Tauri IPC bridge (ipc.ts) & formatters (format.ts)
│   ├── test/                       # Vitest + Testing Library unit/UI tests
│   ├── types/                      # Shared TypeScript interfaces mirroring Rust models
│   └── views/                      # All 12 navigation views
└── src-tauri/                      # Tauri 2 + Rust core backend
    ├── capabilities/default.json   # Least-privilege Tauri v2 capability manifest
    ├── icons/                      # PNG, ICO, ICNS application icons
    ├── entitlements.plist          # macOS entitlements
    ├── Info.plist                  # macOS Local Network & Bonjour usage descriptions
    ├── tauri.conf.json             # App metadata, CSP, NSIS/WiX/DMG bundle config
    └── src/
        ├── antivirus.rs            # Defender/ClamAV integration, EICAR/heuristics, Quarantine vault
        ├── cleanup.rs              # Safe cleanup engine, protected-path guardrails, SHA-256 duplicates
        ├── db.rs                   # SQLite persistence (WAL mode) & migrations
        ├── diagnostics.rs          # System overview telemetry (sysinfo)
        ├── lib.rs                  # AppState & 38 Tauri IPC command handlers
        ├── licensing.rs            # HMAC-SHA256 offline license verification & tiers
        ├── models.rs               # Strongly-typed Serde DTOs
        ├── network.rs              # ARP discovery, OUI lookup, manual CRUD & merge, Demo dataset
        ├── performance.rs          # Process/startup analysis & before/after snapshots
        ├── platform/
        │   ├── mod.rs              # Cross-platform dispatch
        │   ├── windows.rs          # Windows 10/11 APIs (Defender, NetFirewall, Startup, Recycle Bin)
        │   └── macos.rs            # macOS 14/15/26 APIs (ClamAV, socketfilterfw, LaunchAgents, SIP/FDA)
        ├── realtime.rs             # Event-driven filesystem watcher (notify)
        ├── reports.rs              # Security report builder & HTML/PDF export
        └── smart_scan.rs           # 16-category Smart Scan orchestrator & progress events
```

## Security & Platform Entitlements

### Windows Code Signing
Set `bundle.windows.certificateThumbprint` in `src-tauri/tauri.conf.json` or sign the generated NSIS/MSI installers in CI with `signtool.exe` using an EV Code Signing Certificate and RFC 3161 timestamp server (`http://timestamp.digicert.com`).

### macOS Signing & Notarization
Provide the following GitHub Actions secrets for `.github/workflows/release.yml`:
- `APPLE_CERTIFICATE` (base64 `.p12`)
- `APPLE_CERTIFICATE_PASSWORD`
- `APPLE_SIGNING_IDENTITY` (`Developer ID Application: ...`)
- `APPLE_ID`, `APPLE_PASSWORD` (app-specific password), and `APPLE_TEAM_ID`

### Transparent Platform Limitations
1. **Real-Time Antivirus:** Uses OS event-driven user-space filesystem monitoring (`notify`) combined with Microsoft Defender (Windows) or ClamAV (macOS). Kernel-mode minifilter drivers (Windows ELAM/WHQL) and macOS Endpoint Security Framework (`com.apple.developer.endpoint-security.client`) require dedicated commercial vendor entitlements from Microsoft and Apple.
2. **macOS Permissions:** Full Disk Access must be granted by the user in **System Settings > Privacy & Security > Full Disk Access** to scan protected app caches and Safari data. System Integrity Protection (SIP) and Gatekeeper are strictly respected and never bypassed.
3. **Firewall Modification:** Enabling or modifying Windows Defender Firewall (`netsh advfirewall`) or macOS Application Firewall (`socketfilterfw`) requires Administrator elevation.
