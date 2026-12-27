import fs from "node:fs/promises";
import path from "node:path";
import type {
  AuditReport,
  AuditedServiceWorker,
  BlocklistRecord,
  BlockOperationResult,
  BrowserEngine,
  DiscoveredProfile,
  QuarantineEntry,
  RemovalOptions,
  RemovalResult,
  ScanOptions,
  ThreatLevel
} from "./types/index.js";
import { THREAT_LEVEL_ORDER } from "./types/index.js";
import {
  getDefaultPlatformEnv,
  resolveBrowserRoots,
  type PlatformEnv
} from "./platform/browser-registry.js";
import { ChromiumAdapter } from "./browsers/chromium/chromium-adapter.js";
import { FirefoxAdapter } from "./browsers/firefox/firefox-adapter.js";
import { scanRegistrationsInParallel } from "./scanner/worker-pool.js";
import {
  normalizeOriginForBlocklist,
  readBlocklist
} from "./blocking/blocklist-store.js";
import { Tier1ReinstallBlocker } from "./blocking/tier1-blocker.js";
import {
  removeServiceWorker,
  removeServiceWorkers
} from "./remediation/remover.js";
import {
  listQuarantineEntries,
  restoreQuarantineEntry
} from "./remediation/quarantine.js";

async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function detectEngineForCustomDir(dir: string): Promise<BrowserEngine> {
  if (
    (await pathExists(path.join(dir, "serviceworker.txt"))) ||
    (await pathExists(path.join(dir, "profiles.ini"))) ||
    (await pathExists(path.join(dir, "permissions.sqlite")))
  ) {
    return "gecko";
  }
  return "chromium";
}

export class ServiceWorkerAuditor {
  private readonly chromium = new ChromiumAdapter();
  private readonly firefox = new FirefoxAdapter();
  private readonly blocker = new Tier1ReinstallBlocker();

  async discoverAllProfiles(
    options: ScanOptions = {},
    platformEnv: PlatformEnv = getDefaultPlatformEnv()
  ): Promise<DiscoveredProfile[]> {
    const profilesByPath = new Map<string, DiscoveredProfile>();

    // 1. Custom profile directories (--profile-dir)
    if (options.customProfileDirs && options.customProfileDirs.length > 0) {
      for (const custom of options.customProfileDirs) {
        const resolvedPath = path.resolve(custom.path);
        const engine = custom.engine ?? (await detectEngineForCustomDir(resolvedPath));
        const adapter = engine === "gecko" ? this.firefox : this.chromium;
        const browserId = engine === "gecko" ? "firefox" : "chrome";
        const browserName =
          custom.browserName ??
          (engine === "gecko" ? "Custom Gecko Profile" : "Custom Chromium Profile");
        const found = await adapter.discoverProfiles(
          resolvedPath,
          browserId,
          browserName,
          "custom"
        );
        for (const p of found) {
          profilesByPath.set(p.profileDir, p);
        }
      }
      // If customProfileDirs were explicitly provided and no standard browsers were requested,
      // return only custom profiles unless browserFilter includes standard browsers.
      if (!options.browserFilter || options.browserFilter.length === 0) {
        return Array.from(profilesByPath.values());
      }
    }

    // 2. Auto-discover all registered browsers on this OS in parallel
    const roots = resolveBrowserRoots(platformEnv, options.browserFilter);
    const rootResults = await Promise.all(
      roots.map(async (root) => {
        const adapter = root.browser.engine === "gecko" ? this.firefox : this.chromium;
        return adapter.discoverProfiles(
          root.userDataDir,
          root.browser.id,
          root.browser.name,
          root.channel,
          root.browser.singleProfileRoot
        );
      })
    );
    for (const found of rootResults) {
      for (const p of found) {
        profilesByPath.set(p.profileDir, p);
      }
    }

    return Array.from(profilesByPath.values());
  }

  async runAudit(
    options: ScanOptions = {},
    platformEnv: PlatformEnv = getDefaultPlatformEnv()
  ): Promise<AuditReport> {
    const [profiles, blockedRecords] = await Promise.all([
      this.discoverAllProfiles(options, platformEnv),
      readBlocklist(options.blocklistPath)
    ]);
    const blockedOrigins = new Set(blockedRecords.map((r) => r.origin));

    const errors: AuditReport["errors"] = [];

    // 1. Extract Service Workers across ALL discovered browser profiles in parallel
    const extractedPerProfile = await Promise.all(
      profiles.map(async (profile) => {
        const adapter = profile.engine === "gecko" ? this.firefox : this.chromium;
        try {
          const extracted = await adapter.extractRegistrations(profile);
          return {
            profile,
            registrations: extracted.registrations,
            errors: extracted.errors
          };
        } catch (err) {
          return {
            profile,
            registrations: [],
            errors: [(err as Error).message]
          };
        }
      })
    );

    const allRegistrations = [];
    for (const item of extractedPerProfile) {
      for (const msg of item.errors) {
        errors.push({
          browserId: item.profile.browserId,
          profileDir: item.profile.profileDir,
          message: msg
        });
      }
      allRegistrations.push(...item.registrations);
    }

    // 2. Scan all extracted Service Workers in parallel across a multi-threaded Worker Thread pool
    const scannedItems = await scanRegistrationsInParallel(allRegistrations, {
      enableDeobfuscation: options.enableDeobfuscation ?? true,
      deobfuscationTimeoutMs: options.deobfuscationTimeoutMs ?? 5000
    });

    const workers: AuditedServiceWorker[] = scannedItems.map(({ registration, scan }) => ({
      registration,
      scan,
      isBlockedTier1: blockedOrigins.has(
        normalizeOriginForBlocklist(registration.origin)
      )
    }));

    // Default organization: Threat Level severity first, then score desc, then Browser name, then Origin
    workers.sort((a, b) => {
      const tlDiff =
        THREAT_LEVEL_ORDER[a.scan.threatLevel] -
        THREAT_LEVEL_ORDER[b.scan.threatLevel];
      if (tlDiff !== 0) return tlDiff;
      if (b.scan.score !== a.scan.score) return b.scan.score - a.scan.score;
      const bDiff = a.registration.browserName.localeCompare(
        b.registration.browserName
      );
      if (bDiff !== 0) return bDiff;
      return a.registration.origin.localeCompare(b.registration.origin);
    });

    const byThreatLevel: Record<ThreatLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      CLEAN: 0,
      UNEXTRACTED: 0
    };
    const byBrowser: Record<string, number> = {};

    for (const w of workers) {
      byThreatLevel[w.scan.threatLevel]++;
      byBrowser[w.registration.browserName] =
        (byBrowser[w.registration.browserName] ?? 0) + 1;
    }

    return {
      generatedAt: new Date().toISOString(),
      platform: platformEnv.platform,
      profilesDiscovered: profiles,
      workers,
      summary: {
        totalWorkers: workers.length,
        byThreatLevel,
        byBrowser,
        blockedOriginsCount: blockedRecords.length
      },
      errors
    };
  }

  async removeWorker(
    worker: AuditedServiceWorker,
    options?: RemovalOptions,
    profilesForBlocking?: DiscoveredProfile[]
  ): Promise<RemovalResult> {
    return removeServiceWorker(worker, options, profilesForBlocking);
  }

  async removeWorkers(
    workers: AuditedServiceWorker[],
    options?: RemovalOptions,
    profilesForBlocking?: DiscoveredProfile[]
  ): Promise<RemovalResult[]> {
    return removeServiceWorkers(workers, options, profilesForBlocking);
  }

  async blockOrigin(
    origin: string,
    profiles: DiscoveredProfile[],
    options?: {
      reason?: string;
      force?: boolean;
      blocklistPath?: string;
      quarantineBaseDir?: string;
    }
  ): Promise<BlockOperationResult[]> {
    return this.blocker.block(origin, profiles, options);
  }

  async unblockOrigin(
    origin: string,
    profiles: DiscoveredProfile[],
    options?: { force?: boolean; blocklistPath?: string }
  ): Promise<BlockOperationResult[]> {
    return this.blocker.unblock(origin, profiles, options);
  }

  async listBlocked(options?: {
    blocklistPath?: string;
  }): Promise<BlocklistRecord[]> {
    return this.blocker.listBlocked(options);
  }

  async listQuarantine(baseDir?: string): Promise<QuarantineEntry[]> {
    return listQuarantineEntries(baseDir);
  }

  async restoreQuarantine(
    quarantineId: string,
    options?: { baseDir?: string; force?: boolean }
  ) {
    return restoreQuarantineEntry(quarantineId, options);
  }
}
