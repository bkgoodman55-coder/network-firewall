# Network Firewall

**Complete System Security & Performance Optimization**

A lightweight, commercial-grade desktop cybersecurity, antivirus integration, system cleanup, performance optimization, firewall management, and local network monitoring application built with **Tauri 2 + Rust + React + TypeScript + Tailwind CSS + SQLite** for **Windows 10/11 (64-bit)** and **macOS 14 Sonoma / 15 Sequoia / 26 Tahoe (Apple Silicon & Intel)**.

---

## Key Features

1. **Main Security Dashboard** — Real-time CPU, RAM, disk, uptime, OS version, antivirus status, native firewall status, connected network devices, last scan/cleanup dates, security score gauge, and one-click action buttons.
2. **One-Click 16-Point Smart Scan** — Checks malware, PUAs, temp files, application caches, browser caches, logs, startup apps, background processes, storage, firewall, OS security updates, network config, connected devices, resource-intensive apps, browser extensions, and security settings with Pause/Resume/Cancel and **Review & Fix** confirmation.
3. **Genuine Windows & macOS System Cleanup** — Safe temp/cache/browser/log/thumbnail/crash-dump/old-installer/Recycle Bin & Trash cleanup, >100 MB large file finder, SHA-256 verified duplicate finder, and strict protected-path guardrails that never delete OS core files, personal documents, or browser passwords.
4. **Performance Optimization** — Actual OS measurements for CPU, RAM, disk, battery, top processes, startup application toggling, and **Before & After** measured snapshot comparisons (no fake RAM boosters).
5. **Antivirus & Malware Detection** — Integrates **Microsoft Defender** (`MpCmdRun.exe` / PowerShell) on Windows and **ClamAV** (`clamscan` / `freshclam`) on macOS alongside a deterministic built-in EICAR & malicious-script heuristic engine. Includes Quick, Full, Custom Folder, and File scans, Exclusions, Scan History, and an obfuscated **Quarantine Vault** with Restore and Permanent Delete.
6. **Real-Time File Protection** — Event-driven filesystem monitoring (`notify` crate) watching `Downloads` and `Desktop` for newly created/modified files without heavy background polling.
7. **Network Firewall Management** — Live inspection and safe activation of **Windows Defender Firewall** (Domain/Private/Public profiles) and **macOS Application Firewall** (`socketfilterfw`), plus local IP, default gateway, DNS, Wi-Fi encryption, active rules, and established TCP connections.
8. **Automatic Network Device Discovery & Interactive Topology** — Discovers local network devices via ARP / Gateway / Local Host with offline OUI MAC-to-manufacturer lookup, displayed in an interactive **SVG Network Topology Map** with the Wi-Fi router at the center.
9. **Manual Network Device Management** — Full SQLite-backed CRUD (`Add Device`, Edit, Rename, Delete, Search, Filter), automatic merge with discovered devices by MAC/IP, connectivity confirmation, and strict separation of **Connection Status** and **Protection Status**.
10. **Isolated Demonstration Mode** — Dedicated presentation dataset with a persistent **DEMO MODE** banner, never written to live customer tables or represented as operational telemetry.
11. **Licensing & Protection Plans** — Trial, 1/2/3/5-Year, and Lifetime tiers with offline HMAC-SHA256 license verification, hardware fingerprinting, and explicit separation from OS-native security protections.
12. **Security Reports & Configurable Branding** — Printable PDF/HTML reports and runtime white-label branding (`branding.json` or UI editor) without recompilation.

---

## Architecture & Lightweight Design

- **Frontend:** React 18, TypeScript, Tailwind CSS, Lucide icons — compiled production bundle is **~84 KB gzipped** (`dist/assets/`).
- **Desktop Shell:** Tauri 2 (uses native OS WebView2 on Windows and WKWebView on macOS instead of bundling Chromium/Electron).
- **Backend Core:** Native Rust (`src-tauri/src/`) with `rusqlite` (bundled SQLite WAL mode), `sysinfo`, `notify`, `sha2`, `hmac`, `walkdir`.
- **Target Resource Profile:** <1% idle CPU, ~50–150 MB RAM, fast native startup.

---

## Quick Start & Building Native Installers

### Prerequisites

- **All Platforms:** Node.js 20+, Rust 1.77+ (`rustup`)
- **Windows:** Visual Studio Build Tools (Desktop development with C++), WebView2 Runtime, NSIS / WiX (auto-downloaded by Tauri)
- **macOS:** Xcode Command Line Tools (`xcode-select --install`), Rust targets `aarch64-apple-darwin` and `x86_64-apple-darwin`

### Development

```bash
npm install
npm run tauri:dev
```

### Production Builds

- **Windows (`NetworkFirewallSetup.exe` & `NetworkFirewall.msi`):**
  ```powershell
  .\scripts\build-windows.ps1
  ```
- **macOS Universal (`NetworkFirewall.app` & `NetworkFirewall.dmg`):**
  ```bash
  ./scripts/build-macos.sh
  ```
- **Automated CI/CD:** Push a git tag `v1.0.0` or trigger `.github/workflows/release.yml` in GitHub Actions to build signed Windows and macOS Universal installers automatically.

---

## Documentation

- [Developer Guide](docs/DEVELOPER_GUIDE.md)
- [User Guide](docs/USER_GUIDE.md)
- [Testing & Verification Report](docs/TESTING.md)
