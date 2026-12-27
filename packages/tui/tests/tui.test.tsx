import type { AuditReport } from "@sw-auditor/core";
import { render } from "ink-testing-library";
import { describe, expect, it } from "vitest";
import { App } from "../src/App.js";
import { parseCliArgs } from "../src/index.js";

function makeSampleReport(): AuditReport {
  return {
    generatedAt: "2026-12-26T12:00:00.000Z",
    platform: "linux",
    profilesDiscovered: [
      {
        id: "p1",
        browserId: "chrome",
        browserName: "Google Chrome",
        engine: "chromium",
        channel: "native",
        userDataDir: "/tmp/chrome",
        profileDir: "/tmp/chrome/Default",
        profileName: "Default",
        profileDisplayName: "Default"
      },
      {
        id: "p2",
        browserId: "firefox",
        browserName: "Mozilla Firefox",
        engine: "gecko",
        channel: "native",
        userDataDir: "/tmp/firefox",
        profileDir: "/tmp/firefox/default",
        profileName: "default",
        profileDisplayName: "default"
      }
    ],
    workers: [
      {
        registration: {
          id: "w-crit",
          browserId: "chrome",
          browserName: "Google Chrome",
          engine: "chromium",
          profileDir: "/tmp/chrome/Default",
          profileName: "Default",
          origin: "https://shadow-c2.example",
          scopeUrl: "https://shadow-c2.example/",
          scriptUrl: "https://shadow-c2.example/sw.js",
          storageLocator: {
            engine: "chromium",
            levelDbDir: "/tmp/chrome/Default/Service Worker/Database",
            scriptCacheDir: "/tmp/chrome/Default/Service Worker/ScriptCache",
            cacheStorageDir: "/tmp/chrome/Default/Service Worker/CacheStorage",
            registrationKeyHex: "00",
            registrationId: "1",
            versionId: "2",
            originKey: "https://shadow-c2.example/",
            resourceIds: ["3"],
            resourceUrls: ["https://shadow-c2.example/sw.js"]
          },
          scripts: [
            {
              url: "https://shadow-c2.example/sw.js",
              isMainScript: true,
              sizeBytes: 120,
              sha256: "abc",
              rawCode: `self.addEventListener('push', e => eval(e.data.text()));`,
              deobfuscatedCode: `self.addEventListener("push", (e) => { eval(e.data.text()); });`,
              deobfuscationApplied: true
            }
          ],
          extractionStatus: "extracted",
          extractionNotes: []
        },
        scan: {
          score: 92,
          threatLevel: "CRITICAL",
          findings: [
            {
              id: "f1",
              ruleId: "sw-dynamic-eval",
              title: "Dynamic code execution (eval) inside 'push' Service Worker handler",
              description: "Arbitrary code execution on push event",
              severity: "CRITICAL",
              source: "sw-probe",
              weight: 55,
              scriptUrl: "https://shadow-c2.example/sw.js",
              location: { line: 1, column: 35 },
              snippet: "eval(e.data.text())",
              analyzedStage: "deobfuscated"
            }
          ],
          indicatorsOfCompromise: {
            urls: [],
            ips: ["198.51.100.42"],
            domains: ["shadow-c2.example"]
          },
          metrics: {},
          benignDampingApplied: false,
          benignFrameworks: [],
          runsInBackground: true,
          backgroundTriggers: ["push"],
          scannedAt: "2026-12-26T12:00:00.000Z"
        },
        isBlockedTier1: false
      },
      {
        registration: {
          id: "w-clean",
          browserId: "firefox",
          browserName: "Mozilla Firefox",
          engine: "gecko",
          profileDir: "/tmp/firefox/default",
          profileName: "default",
          origin: "https://docs.example",
          scopeUrl: "https://docs.example/",
          scriptUrl: "https://docs.example/sw.js",
          storageLocator: {
            engine: "gecko",
            registrarFile: "/tmp/firefox/default/serviceworker.txt",
            originDir: "/tmp/firefox/default/storage/default/https+++docs.example",
            cacheDir: "/tmp/firefox/default/storage/default/https+++docs.example/cache",
            principalLine: "https://docs.example",
            scope: "https://docs.example/",
            activeCacheName: "{uuid}",
            waitingCacheName: "",
            morgueBodyIds: []
          },
          scripts: [
            {
              url: "https://docs.example/sw.js",
              isMainScript: true,
              sizeBytes: 42,
              sha256: "def",
              rawCode: `self.addEventListener('install', () => {});`,
              deobfuscationApplied: false
            }
          ],
          extractionStatus: "extracted",
          extractionNotes: []
        },
        scan: {
          score: 0,
          threatLevel: "CLEAN",
          findings: [],
          indicatorsOfCompromise: { urls: [], ips: [], domains: [] },
          metrics: {},
          benignDampingApplied: false,
          benignFrameworks: [],
          runsInBackground: false,
          backgroundTriggers: [],
          scannedAt: "2026-12-26T12:00:00.000Z"
        },
        isBlockedTier1: false
      }
    ],
    summary: {
      totalWorkers: 2,
      byThreatLevel: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, CLEAN: 1, UNEXTRACTED: 0 },
      byBrowser: { "Google Chrome": 1, "Mozilla Firefox": 1 },
      blockedOriginsCount: 0,
      backgroundWorkersCount: 1
    },
    errors: []
  };
}

describe("Interactive TUI & CLI (packages/tui)", () => {
  it("renders workers organized by Threat Level & Browser and supports interactive keybindings", async () => {
    const report = makeSampleReport();
    const { lastFrame, stdin, unmount } = render(<App initialReport={report} />);

    const initial = lastFrame() ?? "";
    expect(initial).toContain("SERVICE WORKER SECURITY AUDITOR");
    expect(initial).toContain("CRITICAL");
    expect(initial).toContain("Google Chrome");
    expect(initial).toContain("https://shadow-c2.example/");
    expect(initial).toContain("Mozilla Firefox");
    expect(initial).toContain("sw-dynamic-eval");
    expect(initial).toContain("Off-Site(BG): 1");
    expect(initial).toContain("Runs Off-Site (Background Triggers): push");

    // Allow React 18 effects (Ink useInput listener) to mount
    await new Promise((r) => setTimeout(r, 50));

    // Toggle Off-Site Only filter ('o') — hides clean on-site Firefox worker
    stdin.write("o");
    await new Promise((r) => setTimeout(r, 50));
    expect(lastFrame()).toContain("OFF-SITE");
    expect(lastFrame()).not.toContain("https://docs.example/");
    // Toggle off again
    stdin.write("o");
    await new Promise((r) => setTimeout(r, 50));
    expect(lastFrame()).toContain("https://docs.example/");

    // Toggle grouping to Browser ('g')
    stdin.write("g");
    await new Promise((r) => setTimeout(r, 50));
    expect(lastFrame()).toContain("Grouped by: Browser");

    // Switch inspector to Code View ('c')
    stdin.write("c");
    await new Promise((r) => setTimeout(r, 50));
    expect(lastFrame()).toContain("DEOBFUSCATED");
    expect(lastFrame()).toContain("eval(e.data.text())");

    // Open Delete All confirmation modal ('D')
    stdin.write("D");
    await new Promise((r) => setTimeout(r, 50));
    const modalFrame = lastFrame() ?? "";
    expect(modalFrame).toContain("CONFIRM DELETE ALL (2 Service Workers)");
    expect(modalFrame).toContain("Tier-1 Re-Install Block");

    // Cancel modal ('n')
    stdin.write("n");
    await new Promise((r) => setTimeout(r, 50));
    expect(lastFrame()).not.toContain("CONFIRM DELETE ALL");

    unmount();
  });

  it("parses scriptable CLI flags accurately", () => {
    const parsed = parseCliArgs([
      "--json",
      "--browser",
      "brave",
      "--profile-dir",
      "/tmp/custom-profile",
      "--no-deobfuscate"
    ]);
    expect(parsed.mode).toBe("scan");
    expect(parsed.json).toBe(true);
    expect(parsed.browsers).toEqual(["brave"]);
    expect(parsed.profileDirs).toEqual([{ path: "/tmp/custom-profile" }]);
    expect(parsed.noDeobfuscate).toBe(true);

    const delAll = parseCliArgs(["--remove-all", "--block", "--force", "--background-only"]);
    expect(delAll.mode).toBe("remove-all");
    expect(delAll.block).toBe(true);
    expect(delAll.force).toBe(true);
    expect(delAll.backgroundOnly).toBe(true);
  });
});
