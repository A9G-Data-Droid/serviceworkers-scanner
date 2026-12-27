import fs from "node:fs/promises";
import path from "node:path";
import { createTempSnapshotDir, snapshotDirectory, snapshotFile } from "../../platform/snapshot.js";
import type {
  ChromiumStorageLocator,
  DiscoveredProfile,
  ExtractedScript,
  ServiceWorkerRegistration
} from "../../types/index.js";
import { type BrowserAdapter, computeSha256, extractOrigin, makeWorkerId } from "../adapter.js";
import { extractExtensionIdFromUrl, loadChromiumExtensionMap } from "../extensions.js";
import {
  type BlockfileCacheEntry,
  isBlockfileCacheDirectory,
  readBlockfileCacheDirectory
} from "./blockfile-cache.js";
import { discoverChromiumProfiles } from "./discovery.js";
import { readServiceWorkerLevelDb } from "./leveldb.js";
import {
  computeSimpleCacheEntryHash,
  parseSimpleCacheFile,
  readSimpleCacheDirectory,
  type SimpleCacheEntry
} from "./simple-cache.js";

async function dirExists(p: string): Promise<boolean> {
  try {
    const st = await fs.stat(p);
    return st.isDirectory();
  } catch {
    return false;
  }
}

/**
 * Targeted lock-safe reader for Chromium SimpleCache:
 * Instead of copying & parsing the entire ScriptCache directory (which may hold thousands of
 * stale cache files), snapshots and parses ONLY the exact `<sha1_hash>_0` files for active
 * LevelDB resource_ids / URLs in parallel, falling back to full scan only for misses.
 */
async function readTargetedSimpleCache(
  scriptCacheDir: string,
  snapCacheDir: string,
  neededKeys: Set<string>
): Promise<Map<string, SimpleCacheEntry>> {
  const result = new Map<string, SimpleCacheEntry>();
  if (neededKeys.size === 0) return result;

  const missingKeys: string[] = [];

  await Promise.all(
    Array.from(neededKeys).map(async (key) => {
      const hashPrefix = computeSimpleCacheEntryHash(key);
      const fileName = `${hashPrefix}_0`;
      const srcPath = path.join(scriptCacheDir, fileName);
      const destPath = path.join(snapCacheDir, fileName);

      if (await snapshotFile(srcPath, destPath)) {
        try {
          const buf = await fs.readFile(destPath);
          const parsed = parseSimpleCacheFile(buf, srcPath);
          if (parsed && parsed.key === key) {
            result.set(key, parsed);
            return;
          }
        } catch {
          // Fall through to missingKeys
        }
      }
      missingKeys.push(key);
    })
  );

  // Fallback if any keys missed direct `<hash>_0` lookup (e.g. hash collision suffixes like `<hash>_1_0`
  // or alternate cache filenames): first check collision-suffixed files for missing hashes, then scan remaining `_0` files.
  if (missingKeys.length > 0) {
    let dirEntries: string[];
    try {
      dirEntries = await fs.readdir(scriptCacheDir);
    } catch {
      return result;
    }
    const missingSet = new Set(missingKeys);
    const missingHashes = new Set(missingKeys.map((k) => computeSimpleCacheEntryHash(k)));
    const candidateFiles = dirEntries.filter((f) => {
      if (!f.endsWith("_0")) return false;
      const prefix = f.split("_")[0];
      return missingHashes.has(prefix) && f !== `${prefix}_0`;
    });

    await Promise.all(
      candidateFiles.map(async (fileName) => {
        const srcPath = path.join(scriptCacheDir, fileName);
        const destPath = path.join(snapCacheDir, fileName);
        if (await snapshotFile(srcPath, destPath)) {
          try {
            const buf = await fs.readFile(destPath);
            const parsed = parseSimpleCacheFile(buf, srcPath);
            if (parsed && missingSet.has(parsed.key)) {
              result.set(parsed.key, parsed);
              missingSet.delete(parsed.key);
            }
          } catch {
            // Skip malformed entry
          }
        }
      })
    );

    // Full directory scan only if keys are still missing and `_0` files exist
    if (missingSet.size > 0 && result.size === 0 && dirEntries.some((f) => f.endsWith("_0"))) {
      await snapshotDirectory(scriptCacheDir, snapCacheDir);
      const all = await readSimpleCacheDirectory(snapCacheDir);
      for (const [k, v] of all) {
        if (neededKeys.has(k)) result.set(k, v);
      }
    }
  }

  return result;
}

export class ChromiumAdapter implements BrowserAdapter {
  readonly engine = "chromium" as const;

  async discoverProfiles(
    userDataDir: string,
    browserId: string,
    browserName: string,
    channel: DiscoveredProfile["channel"],
    singleProfileRoot = false
  ): Promise<DiscoveredProfile[]> {
    return discoverChromiumProfiles(
      userDataDir,
      browserId,
      browserName,
      channel,
      singleProfileRoot
    );
  }

  async extractRegistrations(profile: DiscoveredProfile): Promise<{
    registrations: ServiceWorkerRegistration[];
    errors: string[];
  }> {
    const errors: string[] = [];
    const registrations: ServiceWorkerRegistration[] = [];

    const swRoot = path.join(profile.profileDir, "Service Worker");
    const levelDbDir = path.join(swRoot, "Database");
    const scriptCacheDir = path.join(swRoot, "ScriptCache");
    const cacheStorageDir = path.join(swRoot, "CacheStorage");

    if (!(await dirExists(levelDbDir))) {
      return { registrations, errors };
    }

    const snap = await createTempSnapshotDir("sw-auditor-chromium-");
    try {
      const snapDbDir = path.join(snap.rootDir, "Database");
      const snapCacheDir = path.join(snap.rootDir, "ScriptCache");

      // 1. Snapshot ONLY LevelDB first (small) and read active registrations,
      //    while loading Chromium extension display names in parallel.
      const [, extensionMap] = await Promise.all([
        snapshotDirectory(levelDbDir, snapDbDir),
        loadChromiumExtensionMap(profile.profileDir)
      ]);
      const dbResult = await readServiceWorkerLevelDb(snapDbDir);
      errors.push(...dbResult.warnings);

      if (dbResult.registrations.length === 0) {
        return { registrations, errors };
      }

      // 2. Collect ONLY the cache keys referenced by active registrations
      const neededKeys = new Set<string>();
      for (const rawReg of dbResult.registrations) {
        if (rawReg.resources.length > 0) {
          for (const r of rawReg.resources) {
            if (r.resourceId) neededKeys.add(r.resourceId);
            if (r.url) neededKeys.add(r.url);
          }
        } else {
          if (rawReg.data.versionId) neededKeys.add(rawReg.data.versionId);
          if (rawReg.data.scriptUrl) neededKeys.add(rawReg.data.scriptUrl);
        }
      }

      // 3. Targeted parallel snapshot & Rust WASM parse of ONLY referenced ScriptCache files
      const hasScriptCache = await dirExists(scriptCacheDir);
      const simpleEntries = hasScriptCache
        ? await readTargetedSimpleCache(scriptCacheDir, snapCacheDir, neededKeys)
        : new Map<string, SimpleCacheEntry>();

      let blockfileEntries = new Map<string, BlockfileCacheEntry>();
      if (
        hasScriptCache &&
        simpleEntries.size === 0 &&
        (await isBlockfileCacheDirectory(scriptCacheDir))
      ) {
        await snapshotDirectory(scriptCacheDir, snapCacheDir);
        blockfileEntries = await readBlockfileCacheDirectory(snapCacheDir);
      }

      for (const rawReg of dbResult.registrations) {
        const origin = extractOrigin(
          rawReg.data.scopeUrl || rawReg.data.scriptUrl || rawReg.originKey
        );
        const scripts: ExtractedScript[] = [];
        const extractionNotes: string[] = [];

        const resourceRecords =
          rawReg.resources.length > 0
            ? rawReg.resources
            : [
                {
                  resourceId: rawReg.data.versionId,
                  url: rawReg.data.scriptUrl,
                  sizeBytes: rawReg.data.resourcesTotalSizeBytes ?? 0
                }
              ];

        for (const res of resourceRecords) {
          const isMain = res.url === rawReg.data.scriptUrl || resourceRecords.length === 1;
          const simpleMatch = simpleEntries.get(res.resourceId) ?? simpleEntries.get(res.url);
          const blockMatch = !simpleMatch
            ? (blockfileEntries.get(res.resourceId) ?? blockfileEntries.get(res.url))
            : undefined;

          const matched = simpleMatch ?? blockMatch;
          if (matched) {
            // Detect false-empty extraction vs genuinely 0-byte script on disk:
            // If LevelDB reports size_bytes > 0 (or raw cache stream had bytes) yet extracted body
            // is 0 bytes, classify as extraction failure rather than silently marking CLEAN.
            const expectedSize = Math.max(res.sizeBytes, 0);
            if (matched.body.length === 0 && (expectedSize > 0 || matched.rawStream1Bytes > 0)) {
              extractionNotes.push(
                `Extraction failure for ${res.url} (resource ${res.resourceId}): expected ${expectedSize || matched.rawStream1Bytes} bytes on disk, but extracted 0 bytes from ScriptCache.`
              );
              continue;
            }
            if (matched.body.length === 0) {
              extractionNotes.push(
                `Verified empty script: ${res.url} (resource ${res.resourceId}) is genuinely 0 bytes (LevelDB size_bytes=0, ScriptCache stream1=0 bytes).`
              );
            }
            if ("crcValid" in matched && matched.crcValid === false) {
              extractionNotes.push(
                `SimpleCache CRC-32 mismatch for ${res.url} (resource ${res.resourceId}); script may be truncated or mid-write.`
              );
            }

            scripts.push({
              url: res.url || rawReg.data.scriptUrl,
              isMainScript: isMain,
              resourceId: res.resourceId,
              contentType: matched.contentType,
              contentEncoding: matched.contentEncoding,
              sizeBytes: matched.body.length,
              sha256: computeSha256(matched.body),
              rawCode: matched.bodyUtf8,
              deobfuscationApplied: false
            });
          } else {
            extractionNotes.push(
              `Script resource ${res.resourceId} (${res.url}) registered in LevelDB (size_bytes=${res.sizeBytes}) but missing in ScriptCache`
            );
          }
        }

        const extractionStatus: ServiceWorkerRegistration["extractionStatus"] =
          scripts.length === 0
            ? "unextracted"
            : scripts.length < resourceRecords.length
              ? "partial"
              : "extracted";

        const locator: ChromiumStorageLocator = {
          engine: "chromium",
          levelDbDir,
          scriptCacheDir,
          cacheStorageDir,
          registrationKeyHex: rawReg.keyHex,
          registrationId: rawReg.data.registrationId,
          versionId: rawReg.data.versionId,
          originKey: rawReg.originKey,
          resourceIds: resourceRecords.map((r) => r.resourceId),
          resourceUrls: resourceRecords.map((r) => r.url)
        };

        const extRef = extractExtensionIdFromUrl(
          rawReg.data.scopeUrl || rawReg.data.scriptUrl || origin
        );
        const extensionInfo = extRef ? extensionMap.get(extRef.id) : undefined;

        registrations.push({
          id: makeWorkerId(profile.browserId, profile.profileDir, rawReg.keyHex),
          browserId: profile.browserId,
          browserName: profile.browserName,
          engine: "chromium",
          profileDir: profile.profileDir,
          profileName: profile.profileDisplayName,
          origin,
          scopeUrl: rawReg.data.scopeUrl,
          scriptUrl: rawReg.data.scriptUrl,
          extensionInfo,
          registrationId: rawReg.data.registrationId,
          versionId: rawReg.data.versionId,
          isActive: rawReg.data.isActive,
          hasFetchHandler: rawReg.data.hasFetchHandler,
          lastUpdateCheckTime: rawReg.data.lastUpdateCheckTime,
          storageLocator: locator,
          scripts,
          extractionStatus,
          extractionNotes
        });
      }
    } finally {
      await snap.dispose();
    }

    return { registrations, errors };
  }
}
