import { DatabaseSync } from "node:sqlite";

export interface FirefoxCacheEntryRecord {
  entryId: number;
  cacheId: number;
  cacheName: string;
  namespace: number;
  requestUrl: string;
  responseBodyId: string;
  contentType?: string;
  contentEncoding?: string;
}

/**
 * Decodes Firefox `storage.key` column values.
 * Real Gecko `dom/cache/DBSchema.cpp` binds `nsAString` as a UTF-16LE BLOB
 * (`BindStringAsBlobByName("key", aKey)`), while older/synthetic schemas may store UTF-8 TEXT.
 */
export function decodeFirefoxStorageKey(val: unknown): string {
  if (val === null || val === undefined) return "";
  if (typeof val === "string") return val;
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    const buf = Buffer.from(val.buffer, val.byteOffset, val.byteLength);
    if (buf.length === 0) return "";
    // Heuristic: UTF-16LE ASCII strings (like UUIDs "{xxxx-...}") have even byte length
    // and 0x00 in odd byte positions.
    if (buf.length >= 2 && buf.length % 2 === 0) {
      let oddZeros = 0;
      const samplePairs = Math.min(buf.length / 2, 16);
      for (let i = 0; i < samplePairs; i++) {
        if (buf[i * 2 + 1] === 0x00) oddZeros++;
      }
      if (oddZeros >= Math.ceil(samplePairs * 0.6)) {
        return buf.toString("utf16le").replace(/\0+$/, "");
      }
    }
    return buf.toString("utf8").replace(/\0+$/, "");
  }
  return String(val);
}

function normalizeCacheName(name: string): string {
  return name
    .trim()
    .replace(/^\{|\}$/g, "")
    .toLowerCase();
}

function detectStorageKeyColumn(db: DatabaseSync): "key" | "name" | null {
  const cols = db.prepare("PRAGMA table_info(storage)").all() as Array<{ name: string }>;
  const names = new Set(cols.map((c) => c.name.toLowerCase()));
  if (names.has("key")) return "key";
  if (names.has("name")) return "name";
  return null;
}

/**
 * Reads Service Worker script entries from a snapshotted Firefox `caches.sqlite`
 * using Node.js v26's built-in `node:sqlite` (DatabaseSync).
 *
 * Real Firefox (`dom/cache/DBSchema.cpp`) stores internal Service Worker scripts in:
 *   `storage (namespace INTEGER, key BLOB, cache_id INTEGER)` with `namespace = 1`
 *   (`CHROME_ONLY_NAMESPACE`) and `key` as a UTF-16LE BLOB matching `activeCacheName` / `waitingCacheName`.
 */
export function readFirefoxCachesSqlite(
  sqlitePath: string,
  targetCacheNames?: string[],
  fallbackScriptUrl?: string
): { entries: FirefoxCacheEntryRecord[]; warnings: string[] } {
  const warnings: string[] = [];
  const entries: FirefoxCacheEntryRecord[] = [];

  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(sqlitePath, { readOnly: true });

    const tables = new Set(
      (
        db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{
          name: string;
        }>
      ).map((r) => r.name)
    );

    if (!tables.has("entries")) {
      return { entries, warnings };
    }

    const hasStorage = tables.has("storage");
    const storageKeyCol = hasStorage ? detectStorageKeyColumn(db) : null;
    const hasHeaders = tables.has("response_headers");

    let rows: Array<Record<string, unknown>>;
    if (hasStorage && storageKeyCol) {
      rows = db
        .prepare(
          `SELECT e.id AS entry_id,
                  e.cache_id AS cache_id,
                  s.${storageKeyCol} AS cache_key,
                  s.namespace AS namespace,
                  e.request_url_no_query AS request_url_no_query,
                  e.request_url_query AS request_url_query,
                  e.response_body_id AS response_body_id
           FROM entries e
           JOIN storage s ON s.cache_id = e.cache_id
           WHERE s.namespace = 1`
        )
        .all() as Array<Record<string, unknown>>;
    } else {
      rows = db
        .prepare(
          `SELECT id AS entry_id,
                  cache_id AS cache_id,
                  '' AS cache_key,
                  1 AS namespace,
                  request_url_no_query AS request_url_no_query,
                  request_url_query AS request_url_query,
                  response_body_id AS response_body_id
           FROM entries`
        )
        .all() as Array<Record<string, unknown>>;
    }

    const headerStmt = hasHeaders
      ? db.prepare("SELECT name, value FROM response_headers WHERE entry_id = ?")
      : null;

    const allDecoded: FirefoxCacheEntryRecord[] = [];
    for (const row of rows) {
      const cacheName = decodeFirefoxStorageKey(row.cache_key);
      const baseUrl = String(row.request_url_no_query ?? "");
      const query = String(row.request_url_query ?? "");
      const requestUrl = query ? `${baseUrl}?${query}` : baseUrl;
      const responseBodyId = decodeFirefoxStorageKey(row.response_body_id).trim();
      const entryId = Number(row.entry_id);
      const cacheId = Number(row.cache_id);

      let contentType: string | undefined;
      let contentEncoding: string | undefined;

      if (headerStmt) {
        const hdrs = headerStmt.all(entryId) as Array<{
          name?: string;
          value?: string;
        }>;
        for (const h of hdrs) {
          const n = (h.name ?? "").toLowerCase();
          if (n === "content-type") contentType = h.value;
          if (n === "content-encoding") contentEncoding = h.value;
        }
      }

      allDecoded.push({
        entryId,
        cacheId,
        cacheName,
        namespace: Number(row.namespace ?? 1),
        requestUrl,
        responseBodyId,
        contentType,
        contentEncoding
      });
    }

    const normalizedTargets = new Set(
      (targetCacheNames ?? []).map((n) => normalizeCacheName(n)).filter(Boolean)
    );

    if (normalizedTargets.size > 0) {
      const matchedByName = allDecoded.filter(
        (rec) => rec.cacheName && normalizedTargets.has(normalizeCacheName(rec.cacheName))
      );
      if (matchedByName.length > 0) {
        entries.push(...matchedByName);
      } else if (fallbackScriptUrl) {
        // Fallback: if cacheName changed/rotated in WAL, match by script URL in namespace=1
        const matchedByUrl = allDecoded.filter((rec) => rec.requestUrl === fallbackScriptUrl);
        if (matchedByUrl.length > 0) {
          const matchedCacheIds = new Set(matchedByUrl.map((r) => r.cacheId));
          entries.push(...allDecoded.filter((r) => matchedCacheIds.has(r.cacheId)));
        }
      }
    } else {
      entries.push(...allDecoded);
    }
  } catch (err) {
    warnings.push(
      `Failed reading Firefox caches.sqlite (${sqlitePath}): ${(err as Error).message}`
    );
  } finally {
    if (db) {
      try {
        db.close();
      } catch {
        // ignore
      }
    }
  }

  return { entries, warnings };
}

/**
 * Surgically deletes cache rows belonging to the specified cache names (active/waiting)
 * from Firefox `caches.sqlite` (supporting real Gecko UTF-16LE BLOB `storage.key`)
 * and returns orphaned `response_body_id` UUIDs so their `morgue/*.final` files can be removed.
 */
export function purgeFirefoxCachesSqlite(
  sqlitePath: string,
  cacheNames: string[]
): { deletedEntries: number; orphanedBodyIds: string[] } {
  const targetNormalized = new Set(cacheNames.map((n) => normalizeCacheName(n)).filter(Boolean));
  if (targetNormalized.size === 0) {
    return { deletedEntries: 0, orphanedBodyIds: [] };
  }

  const db = new DatabaseSync(sqlitePath);
  try {
    const keyCol = detectStorageKeyColumn(db);
    if (!keyCol) {
      return { deletedEntries: 0, orphanedBodyIds: [] };
    }

    const storageRows = db
      .prepare(`SELECT cache_id, ${keyCol} AS cache_key FROM storage WHERE namespace = 1`)
      .all() as Array<{ cache_id: number; cache_key: unknown }>;

    const cacheIds = storageRows
      .filter((r) => targetNormalized.has(normalizeCacheName(decodeFirefoxStorageKey(r.cache_key))))
      .map((r) => r.cache_id);

    if (cacheIds.length === 0) {
      return { deletedEntries: 0, orphanedBodyIds: [] };
    }

    const idPlaceholders = cacheIds.map(() => "?").join(", ");

    const entryRows = db
      .prepare(`SELECT id, response_body_id FROM entries WHERE cache_id IN (${idPlaceholders})`)
      .all(...cacheIds) as Array<{ id: number; response_body_id: unknown }>;

    const entryIds = entryRows.map((r) => r.id);
    const bodyIds = entryRows
      .map((r) => decodeFirefoxStorageKey(r.response_body_id).trim())
      .filter(Boolean);

    db.exec("BEGIN IMMEDIATE");
    try {
      const tables = new Set(
        (
          db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{
            name: string;
          }>
        ).map((r) => r.name)
      );

      if (entryIds.length > 0) {
        const entryPlaceholders = entryIds.map(() => "?").join(", ");
        if (tables.has("response_headers")) {
          db.prepare(`DELETE FROM response_headers WHERE entry_id IN (${entryPlaceholders})`).run(
            ...entryIds
          );
        }
        if (tables.has("request_headers")) {
          db.prepare(`DELETE FROM request_headers WHERE entry_id IN (${entryPlaceholders})`).run(
            ...entryIds
          );
        }
        if (tables.has("response_url_list")) {
          db.prepare(`DELETE FROM response_url_list WHERE entry_id IN (${entryPlaceholders})`).run(
            ...entryIds
          );
        }
      }

      db.prepare(`DELETE FROM entries WHERE cache_id IN (${idPlaceholders})`).run(...cacheIds);
      db.prepare(`DELETE FROM storage WHERE cache_id IN (${idPlaceholders})`).run(...cacheIds);
      if (tables.has("caches")) {
        db.prepare(`DELETE FROM caches WHERE id IN (${idPlaceholders})`).run(...cacheIds);
      }

      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    // Check which body IDs are no longer referenced by any remaining entry.
    // Decode every remaining response_body_id (supports both TEXT and UTF-16LE BLOB columns).
    const remainingRows = db.prepare("SELECT response_body_id FROM entries").all() as Array<{
      response_body_id: unknown;
    }>;
    const remainingBodyIds = new Set(
      remainingRows
        .map((r) => normalizeCacheName(decodeFirefoxStorageKey(r.response_body_id)))
        .filter(Boolean)
    );

    const orphanedBodyIds: string[] = [];
    const seenOrphans = new Set<string>();
    for (const bodyId of bodyIds) {
      const norm = normalizeCacheName(bodyId);
      if (norm && !remainingBodyIds.has(norm) && !seenOrphans.has(norm)) {
        seenOrphans.add(norm);
        orphanedBodyIds.push(bodyId);
      }
    }

    return { deletedEntries: entryIds.length, orphanedBodyIds };
  } finally {
    db.close();
  }
}
