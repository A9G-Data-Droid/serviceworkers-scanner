# Cross-Platform Service Worker Security Auditor

A **local-first, cross-platform (Linux & Windows)** security auditing tool that discovers every Service Worker registered across locally installed Chromium-family and Gecko/Firefox-family browsers, extracts persisted JavaScript code (including `importScripts()` dependencies), scans all scripts 100% locally without external APIs, and provides an interactive **zero-browser-trust TUI** plus an **isolated Tauri v2 Desktop GUI**.

## Security Architecture Highlights

- **Zero-Browser-Trust UI:** Never opens a localhost HTTP port or renders into a potentially compromised browser.
  - **Primary TUI (`packages/tui`):** 100% terminal-native (React + Ink).
  - **Isolated Tauri v2 GUI (`packages/gui`):** Private native WebView with strict CSP (`default-src 'self'; worker-src 'none'; connect-src 'none'`) communicating with the Node.js v26 sidecar exclusively over **stdio JSON-RPC**.
- **6-Stage Local Scanner (`packages/scanner-wasm` + `packages/core`):**
  - Security-sensitive untrusted code & binary parsing runs inside a **zero-import pure-Rust WebAssembly sandbox** (`packages/core/wasm/sw_scanner_wasm.wasm`, `WebAssembly.Module.imports === []`, zero JS execution, zero host I/O):
    1. Triage & Fingerprinting (Shannon entropy, string/escape density, Workbox/Firebase/OneSignal/PWA benign framework detection — Rust WASM)
    2. Pure-Static OXC AST Deobfuscator (hex/unicode decoding, constant folding, static `atob`/`fromCharCode`, string-array inlining, computed member normalization — Rust WASM, **zero `eval` / zero `isolated-vm`**)
    3. Deep Static AST & Variable Tracing (`@nodesecure/js-x-ray` on raw & deobfuscated code)
    4. 8 Custom Service Worker OXC AST Probes (`sw-dynamic-eval`, `sw-remote-import-scripts`, `sw-fetch-response-tamper`, `sw-credential-exfil`, `sw-push-rce-or-adware`, `sw-wasm-miner`, `sw-anti-analysis`, `sw-cache-poison` — Rust WASM)
    5. Linear-Time ReDoS-Proof Signature Rule Pack (Rust `regex` engine in WASM for Shadow Workers C2, Magecart skimmers, push adware, Stratum WASM miners)
    6. Explainable Risk Scorer (`0–100` -> `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CLEAN`, `UNEXTRACTED`)
  - Untrusted Chromium Simple Cache `_0` binary parsing and Firefox Snappy Framed Stream decompression also execute inside bounds-checked Rust WASM (with 32 MiB decompression bomb cap).
- **Supported Browsers (Linux native/Flatpak/Snap + Windows `%LOCALAPPDATA%`/`%APPDATA%`):**
  - Chromium family: Chrome (+ Beta/Canary), Brave (+ Beta/Nightly), Chromium, Edge, Vivaldi, Opera, Opera GX
  - Gecko family: Firefox, LibreWolf, Waterfox, Zen Browser
  - Plus `--profile-dir <path>` for custom/portable profiles
- **Safe Removal, Quarantine & Tier-1 Re-Install Blocking:**
  - Read-only scans snapshot profile databases into temp directories (safe while browsers run).
  - Destructive/write actions detect running browser processes first, create reversible Quarantine backups, surgically delete selected or all Service Workers, and optionally apply Tier-1 profile-level blocking (`Preferences` for Chromium, `permissions.sqlite` for Gecko).

## Requirements

- **Toolchain pinned via `.tool-versions` / `mise.toml`** (run `mise install` or `asdf install`):
  - **Node.js `v26.14.0+`** (uses built-in `node:sqlite`)
  - **Rust `1.101.0+`** with the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`) — builds `sw_scanner_wasm.wasm` automatically during `npm run build` / `npm test`
- *(Optional, for native desktop binary)* Platform Tauri v2 WebView dependencies

## Quick Start

```bash
npm install
npm run build

# Launch interactive TUI
npm start

# Non-interactive scan / JSON report
node packages/tui/dist/index.js --scan
node packages/tui/dist/index.js --json --profile-dir /path/to/profile

# Run full verification test suite
npm test
npm run test:fixtures
npm run test:corpus
```
