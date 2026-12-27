import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { ScanResult, ServiceWorkerRegistration } from "../types/index.js";
import { getDefaultScanCachePath } from "../platform/paths.js";

/**
 * Bump this constant whenever scanner probes, rules, deobfuscator, or scoring weights change
 * so stale cached results are automatically invalidated.
 */
export const SCAN_CACHE_SCHEMA_VERSION = "rust-oxc-wasm-v5";

const MAX_PERSISTED_ENTRIES = 1500;
const MAX_CACHED_DEOB_CHARS = 256 * 1024;

export interface CachedScanEntry {
  cacheKey: string;
  schemaVersion: string;
  cachedAt: string;
  scan: ScanResult;
  /** Deobfuscated script code keyed by script SHA-256 (only stored if <= 256 KB to keep cache compact) */
  deobfuscatedBySha256: Record<string, string>;
}

interface ScanCacheDiskFile {
  schemaVersion: string;
  updatedAt: string;
  entries: Record<string, CachedScanEntry>;
}

/**
 * Computes a deterministic content-addressed SHA-256 cache key for a Service Worker registration.
 * Any change to any script's SHA-256, URL, registration origin, extraction status, or deobfuscation mode
 * produces a different key and triggers a fresh scan.
 */
export function computeRegistrationCacheKey(
  reg: ServiceWorkerRegistration,
  enableDeobfuscation: boolean
): string {
  const hash = crypto.createHash("sha256");
  hash.update(SCAN_CACHE_SCHEMA_VERSION);
  hash.update("|");
  hash.update(reg.origin);
  hash.update("|");
  hash.update(reg.extractionStatus);
  hash.update("|");
  hash.update(enableDeobfuscation ? "deob1" : "deob0");

  const sortedScripts = [...reg.scripts].sort((a, b) =>
    `${a.url}|${a.sha256}`.localeCompare(`${b.url}|${b.sha256}`)
  );
  for (const s of sortedScripts) {
    hash.update("|");
    hash.update(s.url);
    hash.update(":");
    hash.update(s.sha256 || crypto.createHash("sha256").update(s.rawCode).digest("hex"));
    hash.update(":");
    hash.update(String(s.sizeBytes));
  }
  return hash.digest("hex");
}

/**
 * Two-tier (in-memory + persistent atomic JSON file) content-addressed scan cache.
 * Eliminates redundant AST parsing, deobfuscation, and rule evaluation for unchanged scripts
 * across rescans, post-delete refreshes, and app restarts.
 */
export class ScanResultCache {
  private readonly memory = new Map<string, CachedScanEntry>();
  private loadedPath: string | null = null;
  private dirty = false;

  async load(cacheFilePath?: string): Promise<void> {
    const target = getDefaultScanCachePath(cacheFilePath);
    if (this.loadedPath === target) return;
    this.loadedPath = target;

    try {
      const raw = await fs.readFile(target, "utf8");
      const parsed = JSON.parse(raw) as ScanCacheDiskFile;
      if (
        parsed?.schemaVersion === SCAN_CACHE_SCHEMA_VERSION &&
        parsed.entries &&
        typeof parsed.entries === "object"
      ) {
        for (const [k, v] of Object.entries(parsed.entries)) {
          if (v?.schemaVersion === SCAN_CACHE_SCHEMA_VERSION && v.scan) {
            this.memory.set(k, v);
          }
        }
      }
    } catch {
      // Cache file doesn't exist yet or is corrupt — start clean
    }
  }

  get(cacheKey: string): CachedScanEntry | undefined {
    return this.memory.get(cacheKey);
  }

  set(
    cacheKey: string,
    registration: ServiceWorkerRegistration,
    scan: ScanResult
  ): void {
    const deobfuscatedBySha256: Record<string, string> = {};
    for (const s of registration.scripts) {
      if (
        s.deobfuscationApplied &&
        s.deobfuscatedCode &&
        s.sha256 &&
        s.deobfuscatedCode.length <= MAX_CACHED_DEOB_CHARS
      ) {
        deobfuscatedBySha256[s.sha256] = s.deobfuscatedCode;
      }
    }

    this.memory.set(cacheKey, {
      cacheKey,
      schemaVersion: SCAN_CACHE_SCHEMA_VERSION,
      cachedAt: new Date().toISOString(),
      scan,
      deobfuscatedBySha256
    });
    this.dirty = true;
  }

  applyCachedDeobfuscation(
    registration: ServiceWorkerRegistration,
    entry: CachedScanEntry
  ): void {
    for (const s of registration.scripts) {
      if (s.sha256 && entry.deobfuscatedBySha256[s.sha256]) {
        s.deobfuscatedCode = entry.deobfuscatedBySha256[s.sha256];
        s.deobfuscationApplied = true;
      }
    }
  }

  async flush(cacheFilePath?: string): Promise<void> {
    if (!this.dirty) return;
    const target = getDefaultScanCachePath(cacheFilePath ?? this.loadedPath ?? undefined);
    const dir = path.dirname(target);
    try {
      await fs.mkdir(dir, { recursive: true });

      // Bound cache size by keeping most recent entries
      let entriesList = Array.from(this.memory.values());
      if (entriesList.length > MAX_PERSISTED_ENTRIES) {
        entriesList.sort((a, b) => b.cachedAt.localeCompare(a.cachedAt));
        entriesList = entriesList.slice(0, MAX_PERSISTED_ENTRIES);
      }

      const entriesObj: Record<string, CachedScanEntry> = {};
      for (const e of entriesList) {
        entriesObj[e.cacheKey] = e;
      }

      const payload: ScanCacheDiskFile = {
        schemaVersion: SCAN_CACHE_SCHEMA_VERSION,
        updatedAt: new Date().toISOString(),
        entries: entriesObj
      };

      const tmp = path.join(
        dir,
        `.scan-cache.json.tmp.${crypto.randomBytes(6).toString("hex")}`
      );
      await fs.writeFile(tmp, JSON.stringify(payload), "utf8");
      await fs.rename(tmp, target);
      this.dirty = false;
    } catch {
      // Non-fatal if cache directory is read-only
    }
  }

  clearMemory(): void {
    this.memory.clear();
    this.loadedPath = null;
    this.dirty = false;
  }
}
