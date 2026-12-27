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
import {
  scanRegistrationsInParallel,
  type ParallelScanItem
} from "./scanner/worker-pool.js";
import {
  ScanResultCache,
  computeRegistrationCacheKey
} from "./scanner/scan-cache.js";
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
  private readonly scanCache = new ScanResultCache();

  private async scanWithCache(
    registrations: import("./types/index.js").ServiceWorkerRegistration[],
    options: ScanOptions
  ): Promise<{
    items: ParallelScanItem[];
    cacheHits: number;
    cacheMisses: number;
  }> {
    const enableDeobfuscation = options.enableDeobfuscation ?? true;
    const useCache = !options.noCache;

    if (useCache) {
      await this.scanCache.load(options.scanCachePath);
    }

    const hits: Array<{ index: number; item: ParallelScanItem }> = [];
    const misses: Array<{
      index: number;
      cacheKey: string;
      reg: import("./types/index.js").ServiceWorkerRegistration;
    }> = [];

    for (let i = 0; i < registrations.length; i++) {
      const reg = registrations[i];
      const cacheKey = computeRegistrationCacheKey(reg, enableDeobfuscation);
      if (useCache) {
        const cached = this.scanCache.get(cacheKey);
        if (cached) {
          this.scanCache.applyCachedDeobfuscation(reg, cached);
          hits.push({
            index: i,
            item: { registration: reg, scan: cached.scan }
          });
          continue;
        }
      }
      misses.push({ index: i, cacheKey, reg });
    }

    const newlyScanned =
      misses.length > 0
        ? await scanRegistrationsInParallel(
            misses.map((m) => m.reg),
            {
              enableDeobfuscation,
              deobfuscationTimeoutMs: options.deobfuscationTimeoutMs ?? 5000
            }
          )
        : [];

    const ordered: Array<ParallelScanItem | undefined> = new Array(registrations.length);
    for (const h of hits) {
      ordered[h.index] = h.item;
    }
    for (let j = 0; j < misses.length; j++) {
      const m = misses[j];
      const scanned = newlyScanned[j];
      if (scanned) {
        ordered[m.index] = scanned;
        this.scanCache.set(m.cacheKey, scanned.registration, scanned.scan);
      }
    }

    if (misses.length > 0) {
      await this.scanCache.flush(options.scanCachePath);
    }

    return {
      items: ordered.filter((x): x is ParallelScanItem => Boolean(x)),
      cacheHits: hits.length,
      cacheMisses: misses.length
    };
  }

  private buildReport(params: {
    platform: import("./types/index.js").PlatformKind;
    profiles: DiscoveredProfile[];
    workers: AuditedServiceWorker[];
    blockedOriginsCount: number;
    errors: AuditReport["errors"];
    cacheHits: number;
    cacheMisses: number;
    durationMs: number;
  }): AuditReport {
    const workers = [...params.workers].sort((a, b) => {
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
      platform: params.platform,
      profilesDiscovered: params.profiles,
      workers,
      summary: {
        totalWorkers: workers.length,
        byThreatLevel,
        byBrowser,
        blockedOriginsCount: params.blockedOriginsCount,
        scanCacheHits: params.cacheHits,
        scanCacheMisses: params.cacheMisses,
        durationMs: Math.round(params.durationMs)
      },
      errors: params.errors
    };
  }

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
    const t0 = performance.now();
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

    // 2. Content-hash cached parallel scan: skip scripts whose SHA-256 hasn't changed
    const { items: scannedItems, cacheHits, cacheMisses } = await this.scanWithCache(
      allRegistrations,
      options
    );

    const workers: AuditedServiceWorker[] = scannedItems.map(({ registration, scan }) => ({
      registration,
      scan,
      isBlockedTier1: blockedOrigins.has(
        normalizeOriginForBlocklist(registration.origin)
      )
    }));

    return this.buildReport({
      platform: platformEnv.platform,
      profiles,
      workers,
      blockedOriginsCount: blockedRecords.length,
      errors,
      cacheHits,
      cacheMisses,
      durationMs: performance.now() - t0
    });
  }

  /**
   * Ultra-fast incremental refresh after deleting, restoring, or modifying Service Workers:
   * Re-extracts ONLY the specified `affectedProfileDirs`, skips scanning unchanged scripts via
   * SHA-256 cache, and preserves untouched browser profiles from `previousReport`.
   */
  async refreshProfiles(
    previousReport: AuditReport,
    affectedProfileDirs: string[],
    options: ScanOptions = {}
  ): Promise<AuditReport> {
    const t0 = performance.now();
    const affectedSet = new Set(affectedProfileDirs);
    const blockedRecords = await readBlocklist(options.blocklistPath);
    const blockedOrigins = new Set(blockedRecords.map((r) => r.origin));

    const targetProfiles = previousReport.profilesDiscovered.filter((p) =>
      affectedSet.has(p.profileDir)
    );

    // If no profiles changed on disk (e.g. Tier-1 block/unblock only), update block flags in-place
    if (targetProfiles.length === 0) {
      const updatedWorkers = previousReport.workers.map((w) => ({
        ...w,
        isBlockedTier1: blockedOrigins.has(
          normalizeOriginForBlocklist(w.registration.origin)
        )
      }));
      return this.buildReport({
        platform: previousReport.platform,
        profiles: previousReport.profilesDiscovered,
        workers: updatedWorkers,
        blockedOriginsCount: blockedRecords.length,
        errors: previousReport.errors,
        cacheHits: updatedWorkers.length,
        cacheMisses: 0,
        durationMs: performance.now() - t0
      });
    }

    const extractedPerProfile = await Promise.all(
      targetProfiles.map(async (profile) => {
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

    const newErrors: AuditReport["errors"] = previousReport.errors.filter(
      (e) => !e.profileDir || !affectedSet.has(e.profileDir)
    );
    const refreshedRegs = [];
    for (const item of extractedPerProfile) {
      for (const msg of item.errors) {
        newErrors.push({
          browserId: item.profile.browserId,
          profileDir: item.profile.profileDir,
          message: msg
        });
      }
      refreshedRegs.push(...item.registrations);
    }

    const { items: scannedItems, cacheHits, cacheMisses } = await this.scanWithCache(
      refreshedRegs,
      options
    );

    const keptWorkers = previousReport.workers
      .filter((w) => !affectedSet.has(w.registration.profileDir))
      .map((w) => ({
        ...w,
        isBlockedTier1: blockedOrigins.has(
          normalizeOriginForBlocklist(w.registration.origin)
        )
      }));

    const refreshedWorkers: AuditedServiceWorker[] = scannedItems.map(
      ({ registration, scan }) => ({
        registration,
        scan,
        isBlockedTier1: blockedOrigins.has(
          normalizeOriginForBlocklist(registration.origin)
        )
      })
    );

    return this.buildReport({
      platform: previousReport.platform,
      profiles: previousReport.profilesDiscovered,
      workers: [...keptWorkers, ...refreshedWorkers],
      blockedOriginsCount: blockedRecords.length,
      errors: newErrors,
      cacheHits: cacheHits + keptWorkers.length,
      cacheMisses,
      durationMs: performance.now() - t0
    });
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
