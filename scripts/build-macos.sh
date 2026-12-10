#!/usr/bin/env bash
# Build Network Firewall for macOS (Universal Apple Silicon + Intel .app & .dmg)
# Prerequisites: Xcode Command Line Tools, Node.js 20+, Rust (aarch64-apple-darwin + x86_64-apple-darwin)
set -euo pipefail

echo "==> Adding macOS Rust targets..."
rustup target add aarch64-apple-darwin x86_64-apple-darwin

echo "==> Installing npm dependencies..."
npm ci

echo "==> Running frontend checks & tests..."
npm run lint
npm test

echo "==> Running Rust backend tests..."
(cd src-tauri && cargo test --verbose)

echo "==> Building Universal macOS .app and .dmg..."
npm run tauri:build -- --target universal-apple-darwin --bundles dmg,app

echo "==> Build complete! Artifacts located in src-tauri/target/universal-apple-darwin/release/bundle/"
