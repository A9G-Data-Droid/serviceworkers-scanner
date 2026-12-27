#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const crateDir = path.join(rootDir, "packages", "scanner-wasm");
const manifestPath = path.join(crateDir, "Cargo.toml");
const builtWasmPath = path.join(
  crateDir,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "sw_scanner_wasm.wasm"
);
const outDir = path.join(rootDir, "packages", "core", "wasm");
const outWasmPath = path.join(outDir, "sw_scanner_wasm.wasm");

const force = process.argv.includes("--force");

function getLatestSourceMtimeMs() {
  const pathsToCheck = [
    manifestPath,
    path.join(crateDir, "Cargo.lock"),
    ...fs
      .readdirSync(path.join(crateDir, "src"))
      .filter((f) => f.endsWith(".rs"))
      .map((f) => path.join(crateDir, "src", f))
  ];
  let latest = 0;
  for (const p of pathsToCheck) {
    try {
      const mtime = fs.statSync(p).mtimeMs;
      if (mtime > latest) latest = mtime;
    } catch {
      // Ignore missing optional file
    }
  }
  return latest;
}

function resolveCargoBin() {
  const exe = process.platform === "win32" ? "cargo.exe" : "cargo";
  const probe = spawnSync(exe, ["--version"], { stdio: "ignore" });
  if (probe.status === 0) return exe;

  const fallback = path.join(os.homedir(), ".cargo", "bin", exe);
  if (fs.existsSync(fallback)) return fallback;

  return null;
}

if (!force && fs.existsSync(outWasmPath)) {
  if (process.env.SW_AUDITOR_SKIP_WASM_BUILD === "1") {
    process.exit(0);
  }
  const wasmMtime = fs.statSync(outWasmPath).mtimeMs;
  if (wasmMtime >= getLatestSourceMtimeMs()) {
    process.exit(0);
  }
}

const cargo = resolveCargoBin();
if (!cargo) {
  console.error(
    "Rust `cargo` was not found in PATH or ~/.cargo/bin. Install Rust (https://rustup.rs) and add the wasm target: `rustup target add wasm32-unknown-unknown`."
  );
  process.exit(1);
}

const result = spawnSync(
  cargo,
  ["build", "--manifest-path", manifestPath, "--target", "wasm32-unknown-unknown", "--release"],
  { stdio: "inherit" }
);

if (result.status !== 0) {
  console.error(
    "Failed to build sw_scanner_wasm.wasm. Ensure the wasm32 target is installed: `rustup target add wasm32-unknown-unknown`."
  );
  process.exit(result.status ?? 1);
}

fs.mkdirSync(outDir, { recursive: true });
fs.copyFileSync(builtWasmPath, outWasmPath);
