# Build Network Firewall for Windows (NSIS EXE + WiX MSI)
# Prerequisites: Node.js 20+, Rust (rustup), Visual Studio C++ Build Tools (MSVC), WebView2
$ErrorActionPreference = "Stop"

Write-Host "==> Installing npm dependencies..." -ForegroundColor Cyan
npm ci

Write-Host "==> Running TypeScript check and frontend tests..." -ForegroundColor Cyan
npm run lint
npm test

Write-Host "==> Running Rust backend tests..." -ForegroundColor Cyan
Push-Location src-tauri
cargo test --verbose
Pop-Location

Write-Host "==> Building Windows production installers (NSIS Setup EXE & MSI)..." -ForegroundColor Cyan
npm run tauri:build -- --bundles nsis,msi

Write-Host "==> Build complete! Artifacts located in src-tauri\target\release\bundle\" -ForegroundColor Green
