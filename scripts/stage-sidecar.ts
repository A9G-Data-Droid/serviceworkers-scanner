#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

interface PackageJson {
  version?: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const rootNodeModules = path.join(rootDir, "node_modules");
const coreDir = path.join(rootDir, "packages", "core");
const corePkgPath = path.join(coreDir, "package.json");
const coreDistDir = path.join(coreDir, "dist");
const coreWasmPath = path.join(coreDir, "wasm", "sw_scanner_wasm.wasm");
const stageDir = path.join(rootDir, "packages", "gui", "src-tauri", "sidecar-stage");

function ensureCoreBuilt(): void {
  if (!fs.existsSync(coreWasmPath)) {
    const wasmRes = spawnSync(process.execPath, [path.join(rootDir, "scripts", "build-wasm.ts")], {
      cwd: rootDir,
      stdio: "inherit"
    });
    if (wasmRes.status !== 0) {
      process.exit(wasmRes.status ?? 1);
    }
  }
  if (!fs.existsSync(path.join(coreDistDir, "rpc", "stdio-server.js"))) {
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const buildRes = spawnSync(npmCmd, ["run", "build", "-w", "@sw-auditor/core"], {
      cwd: rootDir,
      stdio: "inherit"
    });
    if (buildRes.status !== 0) {
      process.exit(buildRes.status ?? 1);
    }
  }
}

function collectRuntimeDeps(initialDeps: string[]): string[] {
  const visited = new Set<string>();
  const queue = [...initialDeps];

  while (queue.length > 0) {
    const dep = queue.shift();
    if (!dep || visited.has(dep)) continue;

    const pkgDir = path.join(rootNodeModules, dep);
    const pkgJsonPath = path.join(pkgDir, "package.json");
    if (!fs.existsSync(pkgJsonPath)) continue;

    visited.add(dep);
    const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as PackageJson;
    const nextDeps = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.optionalDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {})
    ];
    for (const next of nextDeps) {
      if (!visited.has(next)) queue.push(next);
    }
  }

  return Array.from(visited);
}

function isMuslLinux(): boolean {
  if (process.platform !== "linux") return false;
  try {
    const report = process.report?.getReport?.() as
      | { header?: { glibcVersionRuntime?: string } }
      | undefined;
    return !report?.header?.glibcVersionRuntime;
  } catch {
    return false;
  }
}

/**
 * Prunes foreign-OS, foreign-arch, and mismatched-libc native addon prebuilds
 * (e.g. classic-level/prebuilds/android-*, darwin-*, win32-*, linux-arm*, *.musl.node)
 * so Tauri's linuxdeploy doesn't choke on `libc.musl-x86_64.so.1 => not found`
 * and bundles stay lean.
 */
function pruneForeignPrebuilds(pkgDestDir: string): void {
  const prebuildsDir = path.join(pkgDestDir, "prebuilds");
  if (!fs.existsSync(prebuildsDir)) return;

  const targetPlatform = process.platform;
  const targetArch = process.arch;
  const musl = isMuslLinux();

  for (const entry of fs.readdirSync(prebuildsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const entryPath = path.join(prebuildsDir, entry.name);
    const [plat, archPart] = entry.name.split("-");
    const archTokens = (archPart ?? "").split("+");
    const matchesTarget = plat === targetPlatform && archTokens.includes(targetArch);

    if (!matchesTarget) {
      fs.rmSync(entryPath, { recursive: true, force: true });
      continue;
    }

    if (targetPlatform === "linux") {
      for (const file of fs.readdirSync(entryPath)) {
        const isMuslBin = file.includes(".musl.");
        if (file.endsWith(".node") && isMuslBin !== musl) {
          fs.rmSync(path.join(entryPath, file), { force: true });
        }
      }
    }
  }
}

ensureCoreBuilt();

const corePkg = JSON.parse(fs.readFileSync(corePkgPath, "utf8")) as PackageJson;
const runtimeDeps = collectRuntimeDeps(Object.keys(corePkg.dependencies ?? {}));

fs.rmSync(stageDir, { recursive: true, force: true });
fs.mkdirSync(path.join(stageDir, "wasm"), { recursive: true });
fs.mkdirSync(path.join(stageDir, "node_modules"), { recursive: true });

// Minimal package.json so Node treats sidecar/dist/**/*.js as ESM
fs.writeFileSync(
  path.join(stageDir, "package.json"),
  `${JSON.stringify(
    {
      name: "sw-auditor-sidecar-bundle",
      version: corePkg.version ?? "1.0.0",
      private: true,
      type: "module"
    },
    null,
    2
  )}\n`,
  "utf8"
);

// Copy compiled JS (excluding source maps / declaration files to keep bundle lean)
fs.cpSync(coreDistDir, path.join(stageDir, "dist"), {
  recursive: true,
  filter: (src) => !src.endsWith(".map") && !src.endsWith(".d.ts")
});

// Copy zero-import Rust WASM scanner module
fs.copyFileSync(coreWasmPath, path.join(stageDir, "wasm", "sw_scanner_wasm.wasm"));

// Copy production runtime dependency closure for @sw-auditor/core
for (const dep of runtimeDeps) {
  const src = path.join(rootNodeModules, dep);
  const dest = path.join(stageDir, "node_modules", dep);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.cpSync(src, dest, { recursive: true, dereference: true });
  pruneForeignPrebuilds(dest);
}

// Clean stale Tauri AppImage staging dirs (preserving downloaded `tools/`) so
// Tauri never merges leftover files from previous builds into the AppDir.
const releaseBundleDir = path.join(
  rootDir,
  "packages",
  "gui",
  "src-tauri",
  "target",
  "release",
  "bundle"
);
fs.rmSync(path.join(releaseBundleDir, "appimage_deb"), { recursive: true, force: true });
const appimageBundleDir = path.join(releaseBundleDir, "appimage");
if (fs.existsSync(appimageBundleDir)) {
  for (const entry of fs.readdirSync(appimageBundleDir, { withFileTypes: true })) {
    if (entry.isDirectory() && entry.name.endsWith(".AppDir")) {
      fs.rmSync(path.join(appimageBundleDir, entry.name), { recursive: true, force: true });
    }
  }
}

console.log(
  `Staged self-contained Tauri sidecar (${runtimeDeps.length} runtime packages) -> ${path.relative(rootDir, stageDir)}`
);
