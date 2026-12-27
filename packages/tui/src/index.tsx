#!/usr/bin/env node
import { type BrowserEngine, type ScanOptions, ServiceWorkerAuditor } from "@sw-auditor/core";
import { render } from "ink";
import { App } from "./App.js";

interface ParsedCliArgs {
  mode: "tui" | "scan" | "remove-all" | "list-quarantine" | "list-blocked" | "help";
  json: boolean;
  block: boolean;
  force: boolean;
  clearCache: boolean;
  noDeobfuscate: boolean;
  noCache: boolean;
  backgroundOnly: boolean;
  browsers: string[];
  profileDirs: Array<{ path: string; engine?: BrowserEngine }>;
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    mode: "tui",
    json: false,
    block: false,
    force: false,
    clearCache: false,
    noDeobfuscate: false,
    noCache: false,
    backgroundOnly: false,
    browsers: [],
    profileDirs: []
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      result.mode = "help";
    } else if (arg === "--scan") {
      result.mode = "scan";
    } else if (arg === "--json") {
      result.json = true;
      if (result.mode === "tui") result.mode = "scan";
    } else if (arg === "--remove-all") {
      result.mode = "remove-all";
    } else if (arg === "--list-quarantine") {
      result.mode = "list-quarantine";
    } else if (arg === "--list-blocked") {
      result.mode = "list-blocked";
    } else if (arg === "--block") {
      result.block = true;
    } else if (arg === "--force") {
      result.force = true;
    } else if (arg === "--clear-cache") {
      result.clearCache = true;
    } else if (arg === "--no-deobfuscate") {
      result.noDeobfuscate = true;
    } else if (arg === "--no-cache") {
      result.noCache = true;
    } else if (arg === "--background-only") {
      result.backgroundOnly = true;
    } else if (arg === "--browser" && argv[i + 1]) {
      result.browsers.push(argv[++i]);
    } else if (arg === "--profile-dir" && argv[i + 1]) {
      result.profileDirs.push({ path: argv[++i] });
    }
  }

  return result;
}

function printHelp(): void {
  console.log(`
Service Worker Security Auditor (Local-First, Cross-Platform)

Usage:
  sw-auditor [options]

Modes:
  (default)             Launch interactive keyboard-driven TUI
  --scan                Run non-interactive scan and print summary table
  --json                Output full JSON audit report (implies --scan)
  --remove-all          Quarantine and remove ALL discovered Service Workers
  --list-quarantine     List reversible Quarantine backups
  --list-blocked        List Tier-1 blocked origins

Options:
  --browser <id>        Filter browser (e.g. chrome, brave, firefox, edge, librewolf)
  --profile-dir <path>  Scan a custom/portable browser profile directory (repeatable)
  --block               Apply Tier-1 re-install blocking when using --remove-all
  --clear-cache         Also clear origin CacheStorage on Chromium removal
  --no-deobfuscate      Skip Stage 2 Rust OXC WASM AST deobfuscation
  --no-cache            Skip SHA-256 scan cache and force fresh analysis
  --background-only     Show/target only Service Workers that run off-site (push/sync/alarms/etc.)
  --force               Bypass running-browser lock check (use with caution)
  -h, --help            Show this help message
`);
}

async function main(): Promise<void> {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.mode === "help") {
    printHelp();
    return;
  }

  const auditor = new ServiceWorkerAuditor();
  const scanOptions: ScanOptions = {
    browserFilter: args.browsers.length > 0 ? args.browsers : undefined,
    customProfileDirs: args.profileDirs.length > 0 ? args.profileDirs : undefined,
    enableDeobfuscation: !args.noDeobfuscate,
    noCache: args.noCache
  };

  if (args.mode === "list-quarantine") {
    const entries = await auditor.listQuarantine();
    if (args.json) {
      console.log(JSON.stringify(entries, null, 2));
    } else if (entries.length === 0) {
      console.log("No quarantine entries found.");
    } else {
      for (const e of entries) {
        console.log(
          `${e.id} | ${e.browserName} | ${e.origin} | ${e.threatLevel} (${e.score}) | ${e.createdAt}`
        );
      }
    }
    return;
  }

  if (args.mode === "list-blocked") {
    const records = await auditor.listBlocked();
    if (args.json) {
      console.log(JSON.stringify(records, null, 2));
    } else if (records.length === 0) {
      console.log("No Tier-1 blocked origins found.");
    } else {
      for (const r of records) {
        console.log(`${r.origin} | profiles=${r.appliedProfiles.length} | ${r.reason ?? ""}`);
      }
    }
    return;
  }

  if (args.mode === "scan") {
    const report = await auditor.runAudit(scanOptions);
    const workers = args.backgroundOnly
      ? report.workers.filter((w) => w.scan.runsInBackground)
      : report.workers;
    if (args.json) {
      console.log(JSON.stringify(args.backgroundOnly ? { ...report, workers } : report, null, 2));
    } else {
      console.log(
        `Discovered ${report.profilesDiscovered.length} profile(s), ${workers.length} Service Worker(s) (${report.summary.backgroundWorkersCount} run off-site).`
      );
      for (const w of workers) {
        const label = w.registration.extensionInfo
          ? `[EXT: ${w.registration.extensionInfo.name}] ${w.registration.scopeUrl}`
          : w.registration.scopeUrl;
        const bgTag = w.scan.runsInBackground
          ? ` [OFF-SITE: ${w.scan.backgroundTriggers.join(", ")}]`
          : "";
        console.log(
          `[${w.scan.threatLevel.padEnd(11)}] score=${String(w.scan.score).padStart(3)} | ${w.registration.browserName.padEnd(16)} | ${label}${bgTag} (${w.scan.findings.length} findings)`
        );
      }
    }
    return;
  }

  if (args.mode === "remove-all") {
    const report = await auditor.runAudit(scanOptions);
    const targets = args.backgroundOnly
      ? report.workers.filter((w) => w.scan.runsInBackground)
      : report.workers;
    const results = await auditor.removeWorkers(
      targets,
      {
        blockAfterRemoval: args.block,
        clearCacheStorage: args.clearCache,
        force: args.force
      },
      report.profilesDiscovered
    );
    if (args.json) {
      console.log(JSON.stringify(results, null, 2));
    } else {
      const ok = results.filter((r) => r.success).length;
      const fail = results.length - ok;
      console.log(`Removed ${ok}/${results.length} Service Worker(s) (${fail} failed).`);
      for (const r of results.filter((x) => !x.success)) {
        console.error(`  FAILED ${r.origin} (${r.browserId}): ${r.error}`);
      }
    }
    return;
  }

  // Interactive TUI mode
  render(
    <App scanOptions={scanOptions} auditor={auditor} initialBackgroundOnly={args.backgroundOnly} />
  );
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("index.js") ||
    process.argv[1].endsWith("index.tsx") ||
    process.argv[1].endsWith("sw-auditor"));

if (isDirectRun) {
  void main();
}
