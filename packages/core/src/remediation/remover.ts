import fs from "node:fs/promises";
import path from "node:path";
import type {
  AuditedServiceWorker,
  ChromiumStorageLocator,
  DiscoveredProfile,
  FirefoxStorageLocator,
  RemovalOptions,
  RemovalResult
} from "../types/index.js";
import { checkProfileLock } from "../platform/process.js";
import { deleteRegistrationFromLevelDb } from "../browsers/chromium/leveldb.js";
import { findSimpleCacheFilesForKeys } from "../browsers/chromium/simple-cache.js";
import { removeRegistrationsFromServiceWorkerTxt } from "../browsers/firefox/registrar.js";
import { purgeFirefoxCachesSqlite } from "../browsers/firefox/cache-sqlite.js";
import { resolveMorgueFile } from "../browsers/firefox/morgue-snappy.js";
import { createQuarantineBackup } from "./quarantine.js";
import { Tier1ReinstallBlocker } from "../blocking/tier1-blocker.js";

async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function removeChromiumWorker(
  worker: AuditedServiceWorker,
  locator: ChromiumStorageLocator,
  options: RemovalOptions
): Promise<{ quarantineId: string }> {
  // Backup the LevelDB directory and matched ScriptCache files for full reversibility
  const cacheKeys = [
    ...locator.resourceIds,
    ...locator.resourceUrls,
    locator.versionId
  ].filter(Boolean);
  const scriptCacheFiles = await findSimpleCacheFilesForKeys(
    locator.scriptCacheDir,
    cacheKeys
  );
  const realIndexPath = path.join(
    locator.scriptCacheDir,
    "index-dir",
    "the-real-index"
  );

  const pathsToBackup = [locator.levelDbDir, ...scriptCacheFiles];
  if (await pathExists(realIndexPath)) {
    pathsToBackup.push(realIndexPath);
  }
  if (options.clearCacheStorage && (await pathExists(locator.cacheStorageDir))) {
    pathsToBackup.push(locator.cacheStorageDir);
  }

  const quarantine = await createQuarantineBackup(
    worker,
    pathsToBackup,
    options.quarantineBaseDir
  );

  // 1. Surgically remove ONLY this registration's keys from LevelDB
  await deleteRegistrationFromLevelDb(locator.levelDbDir, {
    registrationKeyHex: locator.registrationKeyHex,
    registrationId: locator.registrationId,
    versionId: locator.versionId,
    originKey: locator.originKey
  });

  // 2. Delete corresponding ScriptCache files + force index rebuild on next launch
  for (const file of scriptCacheFiles) {
    await fs.rm(file, { force: true }).catch(() => {});
  }
  if (await pathExists(realIndexPath)) {
    await fs.rm(realIndexPath, { force: true }).catch(() => {});
  }

  // 3. Optionally clear CacheStorage
  if (options.clearCacheStorage && (await pathExists(locator.cacheStorageDir))) {
    await fs.rm(locator.cacheStorageDir, { recursive: true, force: true }).catch(() => {});
  }

  return { quarantineId: quarantine.id };
}

async function removeFirefoxWorker(
  worker: AuditedServiceWorker,
  locator: FirefoxStorageLocator,
  options: RemovalOptions
): Promise<{ quarantineId: string }> {
  const cachesSqlite = path.join(locator.cacheDir, "caches.sqlite");
  const morgueDir = path.join(locator.cacheDir, "morgue");

  const pathsToBackup: string[] = [locator.registrarFile];
  if (await pathExists(cachesSqlite)) {
    pathsToBackup.push(cachesSqlite);
  }
  const morgueFiles: string[] = [];
  for (const bodyId of locator.morgueBodyIds) {
    const resolved = await resolveMorgueFile(morgueDir, bodyId);
    if (resolved) {
      morgueFiles.push(resolved);
      pathsToBackup.push(resolved);
    }
  }

  const quarantine = await createQuarantineBackup(
    worker,
    pathsToBackup,
    options.quarantineBaseDir
  );

  // 1. Atomically rewrite serviceworker.txt removing only this registration
  await removeRegistrationsFromServiceWorkerTxt(locator.registrarFile, [
    { scope: locator.scope, principalLine: locator.principalLine }
  ]);

  // 2. Purge matching rows from caches.sqlite and remove orphaned morgue/*.final files
  if (await pathExists(cachesSqlite)) {
    const cacheNames = [locator.activeCacheName, locator.waitingCacheName].filter(Boolean);
    const { orphanedBodyIds } = purgeFirefoxCachesSqlite(cachesSqlite, cacheNames);
    for (const orphanId of orphanedBodyIds) {
      const f = await resolveMorgueFile(morgueDir, orphanId);
      if (f) {
        await fs.rm(f, { force: true }).catch(() => {});
      }
    }
  }

  return { quarantineId: quarantine.id };
}

/**
 * Safely removes a single audited Service Worker (regardless of threat level):
 *   1. Checks running browser processes/locks (blocks writes if browser is open unless force=true)
 *   2. Saves full reversible quarantine backup
 *   3. Surgically removes registration & cached scripts
 *   4. Optionally applies Tier-1 re-installation blocking
 */
export async function removeServiceWorker(
  worker: AuditedServiceWorker,
  options: RemovalOptions = {},
  profilesForBlocking?: DiscoveredProfile[]
): Promise<RemovalResult> {
  const reg = worker.registration;

  if (!options.force) {
    const lock = await checkProfileLock(reg.profileDir, reg.browserId, reg.engine);
    if (lock.locked) {
      return {
        workerId: reg.id,
        origin: reg.origin,
        scopeUrl: reg.scopeUrl,
        browserId: reg.browserId,
        profileDir: reg.profileDir,
        success: false,
        error: `Cannot delete Service Worker while ${reg.browserName} is running. Please close ${reg.browserName} and retry.`,
        runningProcesses: lock.processes
      };
    }
  }

  try {
    let quarantineId: string;
    if (reg.storageLocator.engine === "chromium") {
      const res = await removeChromiumWorker(worker, reg.storageLocator, options);
      quarantineId = res.quarantineId;
    } else {
      const res = await removeFirefoxWorker(worker, reg.storageLocator, options);
      quarantineId = res.quarantineId;
    }

    let blockedTier1 = false;
    if (options.blockAfterRemoval) {
      const blocker = new Tier1ReinstallBlocker();
      const targetProfiles: DiscoveredProfile[] =
        profilesForBlocking && profilesForBlocking.length > 0
          ? profilesForBlocking
          : [
              {
                id: reg.id,
                browserId: reg.browserId,
                browserName: reg.browserName,
                engine: reg.engine,
                channel: "native",
                userDataDir: path.dirname(reg.profileDir),
                profileDir: reg.profileDir,
                profileName: reg.profileName,
                profileDisplayName: reg.profileName
              }
            ];
      const blockRes = await blocker.block(reg.origin, targetProfiles, {
        reason: `Blocked after removing Service Worker (${worker.scan.threatLevel}, score ${worker.scan.score})`,
        force: options.force,
        blocklistPath: options.blocklistPath,
        quarantineBaseDir: options.quarantineBaseDir
      });
      blockedTier1 = blockRes.some((r) => r.success);
    }

    return {
      workerId: reg.id,
      origin: reg.origin,
      scopeUrl: reg.scopeUrl,
      browserId: reg.browserId,
      profileDir: reg.profileDir,
      success: true,
      quarantineId,
      blockedTier1
    };
  } catch (err) {
    return {
      workerId: reg.id,
      origin: reg.origin,
      scopeUrl: reg.scopeUrl,
      browserId: reg.browserId,
      profileDir: reg.profileDir,
      success: false,
      error: (err as Error).message
    };
  }
}

/**
 * Removes multiple selected Service Workers (or "Delete All") sequentially per profile
 * to avoid concurrent LevelDB / SQLite / serviceworker.txt writes on the same profile.
 */
export async function removeServiceWorkers(
  workers: AuditedServiceWorker[],
  options: RemovalOptions = {},
  profilesForBlocking?: DiscoveredProfile[]
): Promise<RemovalResult[]> {
  const results: RemovalResult[] = [];
  for (const worker of workers) {
    const res = await removeServiceWorker(worker, options, profilesForBlocking);
    results.push(res);
  }
  return results;
}
