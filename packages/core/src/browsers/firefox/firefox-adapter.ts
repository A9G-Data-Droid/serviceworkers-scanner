import fs from "node:fs/promises";
import path from "node:path";
import {
  createTempSnapshotDir,
  snapshotFile,
  snapshotSqliteWithWal
} from "../../platform/snapshot.js";
import type {
  DiscoveredProfile,
  ExtractedScript,
  FirefoxStorageLocator,
  ServiceWorkerRegistration
} from "../../types/index.js";
import { type BrowserAdapter, computeSha256, extractOrigin, makeWorkerId } from "../adapter.js";
import { extractExtensionIdFromUrl, loadFirefoxExtensionMap } from "../extensions.js";
import { readFirefoxCachesSqlite } from "./cache-sqlite.js";
import { discoverFirefoxProfiles } from "./discovery.js";
import { readMorgueBody, resolveMorgueFile } from "./morgue-snappy.js";
import { originToGeckoStorageDirName, parseServiceWorkerTxt } from "./registrar.js";

async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

export class FirefoxAdapter implements BrowserAdapter {
  readonly engine = "gecko" as const;

  async discoverProfiles(
    userDataDir: string,
    browserId: string,
    browserName: string,
    channel: DiscoveredProfile["channel"]
  ): Promise<DiscoveredProfile[]> {
    return discoverFirefoxProfiles(userDataDir, browserId, browserName, channel);
  }

  async extractRegistrations(profile: DiscoveredProfile): Promise<{
    registrations: ServiceWorkerRegistration[];
    errors: string[];
  }> {
    const errors: string[] = [];
    const registrations: ServiceWorkerRegistration[] = [];

    const registrarFile = path.join(profile.profileDir, "serviceworker.txt");
    if (!(await pathExists(registrarFile))) {
      return { registrations, errors };
    }

    const snap = await createTempSnapshotDir("sw-auditor-firefox-");
    try {
      const snapRegistrar = path.join(snap.rootDir, "serviceworker.txt");
      const copied = await snapshotFile(registrarFile, snapRegistrar);
      if (!copied) {
        errors.push(`Unable to snapshot ${registrarFile}`);
        return { registrations, errors };
      }

      const [content, extensionMap, bucketListings] = await Promise.all([
        fs.readFile(snapRegistrar, "utf8"),
        loadFirefoxExtensionMap(profile.profileDir),
        Promise.all(
          ["default", "permanent", "temporary"].map(async (b) => {
            const bucketDir = path.join(profile.profileDir, "storage", b);
            try {
              return { bucketDir, entries: await fs.readdir(bucketDir) };
            } catch {
              return { bucketDir, entries: [] as string[] };
            }
          })
        )
      ]);
      const storageBuckets = bucketListings.map((b) => b.bucketDir);
      const parsed = parseServiceWorkerTxt(content);

      // Process all Firefox serviceworker.txt entries in parallel, snapshotting ONLY
      // caches.sqlite* and the specific morgue/*.final body UUIDs referenced by namespace=1
      // (never recursively copying the entire morgue/ directory!).
      const perEntryResults = await Promise.all(
        parsed.entries.map(async (entry, i) => {
          const localErrors: string[] = [];
          const origin = entry.origin || extractOrigin(entry.scope || entry.scriptSpec);
          const baseSanitized = originToGeckoStorageDirName(origin, "");
          const baseSanitizedLower = baseSanitized.toLowerCase();
          const dirName = originToGeckoStorageDirName(origin, entry.originAttributesSuffix);

          // Search default, permanent, and temporary Gecko QuotaManager buckets
          let originDir = path.join(storageBuckets[0], dirName);
          let originDirExists = await pathExists(originDir);
          let hasCachesSqlite =
            originDirExists && (await pathExists(path.join(originDir, "cache", "caches.sqlite")));

          if (!hasCachesSqlite) {
            outer: for (const { bucketDir, entries } of bucketListings) {
              // Exact or base origin match first
              for (const exactName of [dirName, baseSanitized]) {
                const cand = path.join(bucketDir, exactName);
                if (await pathExists(path.join(cand, "cache", "caches.sqlite"))) {
                  originDir = cand;
                  originDirExists = true;
                  hasCachesSqlite = true;
                  break outer;
                }
                if (!originDirExists && (await pathExists(cand))) {
                  originDir = cand;
                  originDirExists = true;
                }
              }
              // Case-insensitive + partition/container suffix fallback (`^partitionKey=...`, `^userContextId=...`)
              for (const d of entries) {
                const dl = d.toLowerCase();
                if (
                  dl === baseSanitizedLower ||
                  dl.startsWith(`${baseSanitizedLower}^`) ||
                  dl.startsWith(`${baseSanitizedLower}+`)
                ) {
                  const cand = path.join(bucketDir, d);
                  if (await pathExists(path.join(cand, "cache", "caches.sqlite"))) {
                    originDir = cand;
                    originDirExists = true;
                    hasCachesSqlite = true;
                    break outer;
                  }
                  if (!originDirExists) {
                    originDir = cand;
                    originDirExists = true;
                  }
                }
              }
            }
          }

          const cacheDir = path.join(originDir, "cache");
          const cachesSqlite = path.join(cacheDir, "caches.sqlite");
          const morgueDir = path.join(cacheDir, "morgue");

          const scripts: ExtractedScript[] = [];
          const extractionNotes: string[] = [];
          const morgueBodyIds: string[] = [];
          let hadExtractionFailure = false;

          if (hasCachesSqlite) {
            const entrySnapDir = path.join(snap.rootDir, `entry-${i}`);
            const snapSqlite = await snapshotSqliteWithWal(cachesSqlite, entrySnapDir);

            if (snapSqlite) {
              const targetNames = [entry.activeCacheName, entry.waitingCacheName].filter(Boolean);
              const sqliteRes = readFirefoxCachesSqlite(snapSqlite, targetNames, entry.scriptSpec);
              localErrors.push(...sqliteRes.warnings);
              if (sqliteRes.warnings.length > 0) {
                extractionNotes.push(...sqliteRes.warnings);
                hadExtractionFailure = true;
              }
              if (sqliteRes.entries.length === 0) {
                extractionNotes.push(
                  `No matching cache entries found in ${cachesSqlite} for cacheName=${entry.activeCacheName || "(none)"} / script=${entry.scriptSpec}`
                );
                hadExtractionFailure = true;
              }

              // Snapshot and decompress ONLY the referenced morgue/*.final body files in parallel
              await Promise.all(
                sqliteRes.entries.map(async (row, idx) => {
                  if (row.responseBodyId) {
                    morgueBodyIds.push(row.responseBodyId);
                  }
                  const srcMorgueFile = row.responseBodyId
                    ? await resolveMorgueFile(morgueDir, row.responseBodyId)
                    : null;

                  const isMain =
                    row.requestUrl === entry.scriptSpec || sqliteRes.entries.length === 1;

                  if (srcMorgueFile) {
                    const snapMorgueFile = path.join(
                      entrySnapDir,
                      `body-${idx}-${path.basename(srcMorgueFile)}`
                    );
                    const copiedBody = await snapshotFile(srcMorgueFile, snapMorgueFile);
                    const targetFile = copiedBody ? snapMorgueFile : srcMorgueFile;
                    try {
                      const rawStat = await fs.stat(targetFile);
                      const body = await readMorgueBody(targetFile, row.contentEncoding);
                      if (body.length === 0 && rawStat.size > 18) {
                        extractionNotes.push(
                          `Extraction failure for ${row.requestUrl || entry.scriptSpec} (morgue ${row.responseBodyId}): raw file is ${rawStat.size} bytes on disk, but decompression returned 0 bytes.`
                        );
                        hadExtractionFailure = true;
                        return;
                      }
                      if (body.length === 0) {
                        extractionNotes.push(
                          `Verified empty script: ${row.requestUrl || entry.scriptSpec} (morgue ${row.responseBodyId}) is genuinely 0 bytes.`
                        );
                      }
                      scripts.push({
                        url: row.requestUrl || entry.scriptSpec,
                        isMainScript: isMain,
                        resourceId: row.responseBodyId,
                        contentType: row.contentType,
                        contentEncoding: row.contentEncoding,
                        sizeBytes: body.length,
                        sha256: computeSha256(body),
                        rawCode: body.toString("utf8"),
                        deobfuscationApplied: false
                      });
                    } catch (err) {
                      extractionNotes.push(
                        `Failed decompressing morgue body ${row.responseBodyId}: ${(err as Error).message}`
                      );
                      hadExtractionFailure = true;
                    }
                  } else {
                    extractionNotes.push(
                      `Morgue file for UUID ${row.responseBodyId} (${row.requestUrl}) not found on disk`
                    );
                    hadExtractionFailure = true;
                  }
                })
              );
            }
          } else if (originDirExists) {
            extractionNotes.push(
              `Dormant registration: origin storage exists (${originDir}), but its Service Worker script cache (cache/caches.sqlite) was cleared or evicted by Firefox. No script code remains on disk; safe to remove.`
            );
            hadExtractionFailure = true;
          } else {
            extractionNotes.push(
              `Stale/evicted registration in serviceworker.txt: no origin storage directory for ${origin} exists under storage/{default,permanent,temporary}/ (cleared or evicted by Firefox QuotaManager). No script code exists on disk; safe to remove.`
            );
            hadExtractionFailure = true;
          }

          const extractionStatus: ServiceWorkerRegistration["extractionStatus"] =
            scripts.length === 0 ? "unextracted" : hadExtractionFailure ? "partial" : "extracted";

          const locator: FirefoxStorageLocator = {
            engine: "gecko",
            registrarFile,
            originDir,
            cacheDir,
            principalLine: entry.principalLine,
            scope: entry.scope,
            activeCacheName: entry.activeCacheName,
            waitingCacheName: entry.waitingCacheName,
            morgueBodyIds
          };

          const extRef = extractExtensionIdFromUrl(entry.scope || entry.scriptSpec || origin);
          const extensionInfo = extRef ? extensionMap.get(extRef.id) : undefined;

          const reg: ServiceWorkerRegistration = {
            id: makeWorkerId(
              profile.browserId,
              profile.profileDir,
              `${entry.principalLine}|${entry.scope}|${entry.scriptSpec}`
            ),
            browserId: profile.browserId,
            browserName: profile.browserName,
            engine: "gecko",
            profileDir: profile.profileDir,
            profileName: profile.profileDisplayName,
            origin,
            scopeUrl: entry.scope,
            scriptUrl: entry.scriptSpec,
            extensionInfo,
            isActive: Boolean(entry.activeCacheName),
            lastUpdateCheckTime: entry.lastUpdateTime,
            storageLocator: locator,
            scripts,
            extractionStatus,
            extractionNotes
          };

          return { reg, localErrors };
        })
      );

      for (const item of perEntryResults) {
        registrations.push(item.reg);
        errors.push(...item.localErrors);
      }
    } finally {
      await snap.dispose();
    }

    return { registrations, errors };
  }
}
