import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import zlib from "node:zlib";
import { ClassicLevel } from "classic-level";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeMorgueBucket,
  computeSimpleCacheEntryHash,
  decompressHttpBody,
  encodeRegistrationData,
  encodeResourceRecord,
  encodeSimpleCacheFile,
  originToGeckoStorageDirName,
  purgeFirefoxCachesSqlite,
  restoreQuarantineEntry,
  SCAN_CACHE_SCHEMA_VERSION,
  ServiceWorkerAuditor,
  type ServiceWorkerRegistration,
  scanRegistrationsInParallel,
  shutdownScanWorkerPool,
  Tier1ReinstallBlocker
} from "../src/index.js";
import { encodeSnappyFramed } from "./fixtures/snappy-fixture-helper.js";

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await shutdownScanWorkerPool();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe("Safety Guards, Edge Cases & Worker Pool Concurrency", () => {
  it("refuses to overwrite corrupted Chromium Preferences and backs up before failing", async () => {
    const root = await makeTempDir("sw-corrupt-prefs-");
    const profileDir = path.join(root, "Default");
    const quarantineDir = path.join(root, "quarantine");
    const blocklistPath = path.join(root, "blocklist.json");
    await fs.mkdir(profileDir, { recursive: true });

    const brokenJson = "{ broken-json: true,";
    const prefsPath = path.join(profileDir, "Preferences");
    await fs.writeFile(prefsPath, brokenJson, "utf8");

    const blocker = new Tier1ReinstallBlocker();
    const res = await blocker.block(
      "https://evil.example",
      [
        {
          id: "p1",
          browserId: "chrome",
          browserName: "Chrome Test",
          engine: "chromium",
          channel: "custom",
          userDataDir: root,
          profileDir,
          profileName: "Default",
          profileDisplayName: "Default"
        }
      ],
      { force: true, blocklistPath, quarantineBaseDir: quarantineDir }
    );

    expect(res).toHaveLength(1);
    expect(res[0].success).toBe(false);
    expect(res[0].error).toContain("Refusing to overwrite corrupted Chromium Preferences");
    // Original Preferences must remain untouched!
    expect(await fs.readFile(prefsPath, "utf8")).toBe(brokenJson);
    // Backup must still have been created in quarantine/config-backups
    const backups = await fs.readdir(path.join(quarantineDir, "config-backups"));
    expect(backups.some((f) => f.includes("chromium-prefs"))).toBe(true);
  });

  it("rejects non-http(s) origins for Tier-1 blocking and avoids creating permissions.sqlite on unblock", async () => {
    const root = await makeTempDir("sw-tier1-guards-");
    const ffProfileDir = path.join(root, "ff-profile");
    await fs.mkdir(ffProfileDir, { recursive: true });
    const blocklistPath = path.join(root, "blocklist.json");

    const blocker = new Tier1ReinstallBlocker();
    await expect(
      blocker.block(
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        [
          {
            id: "p1",
            browserId: "chrome",
            browserName: "Chrome Test",
            engine: "chromium",
            channel: "custom",
            userDataDir: root,
            profileDir: root,
            profileName: "Default",
            profileDisplayName: "Default"
          }
        ],
        { force: true, blocklistPath }
      )
    ).rejects.toThrow("only supports http(s) origins");

    const unblockRes = await blocker.unblock(
      "https://never-blocked.example",
      [
        {
          id: "p2",
          browserId: "firefox",
          browserName: "Firefox Test",
          engine: "gecko",
          channel: "custom",
          userDataDir: root,
          profileDir: ffProfileDir,
          profileName: "default",
          profileDisplayName: "default"
        }
      ],
      { force: true, blocklistPath }
    );
    expect(unblockRes[0].success).toBe(true);
    await expect(fs.access(path.join(ffProfileDir, "permissions.sqlite"))).rejects.toThrow();
  });

  it("enforces the 32 MiB HTTP decompression bomb safety limit", () => {
    // 33 MiB of zeros compresses to ~33 KiB with gzip, testing maxOutputLength enforcement
    const zeros = Buffer.alloc(33 * 1024 * 1024);
    const bomb = zlib.gzipSync(zeros);
    expect(() => decompressHttpBody(bomb, "gzip")).toThrow("safety limit");
  });

  it("rejects path traversal quarantine IDs in restoreQuarantineEntry", async () => {
    const root = await makeTempDir("sw-quarantine-traversal-");
    const res = await restoreQuarantineEntry("../etc/passwd", {
      baseDir: root,
      force: true
    });
    expect(res.success).toBe(false);
    expect(res.error).toContain("Invalid quarantine ID");
  });

  it("preserves shared UTF-16LE BLOB response_body_id in Firefox caches.sqlite purge", async () => {
    const root = await makeTempDir("sw-ff-blob-orphan-");
    const sqlitePath = path.join(root, "caches.sqlite");
    const sharedUuid = "12345678-1234-1234-1234-1234567890ab";
    const uniqueUuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    const db = new DatabaseSync(sqlitePath);
    db.exec(`
      CREATE TABLE caches (id INTEGER PRIMARY KEY);
      CREATE TABLE storage (namespace INTEGER, key BLOB, cache_id INTEGER);
      CREATE TABLE entries (id INTEGER PRIMARY KEY, cache_id INTEGER, request_url_no_query TEXT, request_url_query TEXT, response_body_id BLOB);
    `);
    db.prepare("INSERT INTO caches (id) VALUES (1), (2)").run();
    db.prepare("INSERT INTO storage (namespace, key, cache_id) VALUES (1, ?, 1)").run(
      Buffer.from("{cache-one}", "utf16le")
    );
    db.prepare("INSERT INTO storage (namespace, key, cache_id) VALUES (1, ?, 2)").run(
      Buffer.from("{cache-two}", "utf16le")
    );
    // Cache 1 references sharedUuid + uniqueUuid; Cache 2 ALSO references sharedUuid as UTF-16LE BLOB
    db.prepare(
      "INSERT INTO entries (id, cache_id, request_url_no_query, request_url_query, response_body_id) VALUES (1, 1, 'https://a.example/sw.js', '', ?)"
    ).run(Buffer.from(sharedUuid, "utf16le"));
    db.prepare(
      "INSERT INTO entries (id, cache_id, request_url_no_query, request_url_query, response_body_id) VALUES (2, 1, 'https://a.example/dep.js', '', ?)"
    ).run(Buffer.from(uniqueUuid, "utf16le"));
    db.prepare(
      "INSERT INTO entries (id, cache_id, request_url_no_query, request_url_query, response_body_id) VALUES (3, 2, 'https://a.example/sw.js', '', ?)"
    ).run(Buffer.from(sharedUuid, "utf16le"));
    db.close();

    const { deletedEntries, orphanedBodyIds } = purgeFirefoxCachesSqlite(sqlitePath, [
      "{cache-one}"
    ]);
    expect(deletedEntries).toBe(2);
    expect(orphanedBodyIds).toEqual([uniqueUuid]);
    expect(orphanedBodyIds).not.toContain(sharedUuid);
  });

  it("classifies verified 0-byte Firefox script as extracted CLEAN (not partial)", async () => {
    const root = await makeTempDir("sw-ff-empty-");
    const profileDir = path.join(root, "profile");
    const origin = "https://empty-ff.example";
    const cacheUuid = "{99999999-8888-7777-6666-555555555555}";
    const bodyUuid = "11111111-2222-3333-4444-555555555500";
    const originDir = path.join(
      profileDir,
      "storage",
      "default",
      originToGeckoStorageDirName(origin),
      "cache"
    );
    const morgueBucket = path.join(originDir, "morgue", computeMorgueBucket(bodyUuid));
    await fs.mkdir(morgueBucket, { recursive: true });
    await fs.writeFile(path.join(profileDir, "prefs.js"), "// prefs\n");
    await fs.writeFile(
      path.join(profileDir, "serviceworker.txt"),
      `11\n\n${origin}/\n${origin}/sw.js\ntrue\n${cacheUuid}\n#\n`
    );

    const db = new DatabaseSync(path.join(originDir, "caches.sqlite"));
    db.exec(`
      CREATE TABLE storage (namespace INTEGER, key BLOB, cache_id INTEGER);
      CREATE TABLE entries (id INTEGER PRIMARY KEY, cache_id INTEGER, request_url_no_query TEXT, request_url_query TEXT, response_body_id TEXT);
    `);
    db.prepare("INSERT INTO storage (namespace, key, cache_id) VALUES (1, ?, 1)").run(
      Buffer.from(cacheUuid, "utf16le")
    );
    db.prepare(
      "INSERT INTO entries (id, cache_id, request_url_no_query, request_url_query, response_body_id) VALUES (1, 1, ?, '', ?)"
    ).run(`${origin}/sw.js`, bodyUuid);
    db.close();

    await fs.writeFile(
      path.join(morgueBucket, `{${bodyUuid}}.final`),
      encodeSnappyFramed(Buffer.alloc(0))
    );

    const auditor = new ServiceWorkerAuditor();
    const report = await auditor.runAudit({
      customProfileDirs: [{ path: profileDir, engine: "gecko", browserName: "Firefox Test" }],
      noCache: true
    });
    expect(report.workers).toHaveLength(1);
    expect(report.workers[0].registration.extractionStatus).toBe("extracted");
    expect(report.workers[0].scan.threatLevel).toBe("CLEAN");
  });

  it("extracts SimpleCache collision-suffixed files (<hash>_1_0) and preserves scan cache on noCache=true", async () => {
    const root = await makeTempDir("sw-collision-nocache-");
    const profileDir = path.join(root, "Default");
    const swDbDir = path.join(profileDir, "Service Worker", "Database");
    const scriptCacheDir = path.join(profileDir, "Service Worker", "ScriptCache");
    const scanCachePath = path.join(root, "scan-cache.json");
    await fs.mkdir(swDbDir, { recursive: true });
    await fs.mkdir(scriptCacheDir, { recursive: true });
    await fs.writeFile(path.join(profileDir, "Preferences"), "{}");

    const db = new ClassicLevel<Buffer, Buffer>(swDbDir, {
      keyEncoding: "buffer",
      valueEncoding: "buffer",
      createIfMissing: true
    });
    await db.open();
    await db.batch([
      {
        type: "put",
        key: Buffer.from("REG:https://normal.example/\x001"),
        value: encodeRegistrationData({
          registrationId: 1,
          scopeUrl: "https://normal.example/",
          scriptUrl: "https://normal.example/sw.js",
          versionId: 10
        })
      },
      {
        type: "put",
        key: Buffer.from("RES:10\x00401"),
        value: encodeResourceRecord({
          resourceId: 401,
          url: "https://normal.example/sw.js",
          sizeBytes: 50
        })
      },
      {
        type: "put",
        key: Buffer.from("REG:https://collided.example/\x002"),
        value: encodeRegistrationData({
          registrationId: 2,
          scopeUrl: "https://collided.example/",
          scriptUrl: "https://collided.example/sw.js",
          versionId: 20
        })
      },
      {
        type: "put",
        key: Buffer.from("RES:20\x00402"),
        value: encodeResourceRecord({
          resourceId: 402,
          url: "https://collided.example/sw.js",
          sizeBytes: 60
        })
      }
    ]);
    await db.close();

    // Write 401 as normal `<hash>_0`, and 402 as collision-suffixed `<hash>_1_0`
    await fs.writeFile(
      path.join(scriptCacheDir, `${computeSimpleCacheEntryHash("401")}_0`),
      encodeSimpleCacheFile({
        key: "401",
        body: Buffer.from("self.addEventListener('install', () => {});")
      })
    );
    await fs.writeFile(
      path.join(scriptCacheDir, `${computeSimpleCacheEntryHash("402")}_1_0`),
      encodeSimpleCacheFile({
        key: "402",
        body: Buffer.from("self.addEventListener('push', (e) => eval(e.data.text()));")
      })
    );

    // Seed persistent scan cache with a sentinel entry
    await fs.writeFile(
      scanCachePath,
      JSON.stringify({
        schemaVersion: SCAN_CACHE_SCHEMA_VERSION,
        updatedAt: new Date().toISOString(),
        entries: {
          "sentinel-key": {
            cacheKey: "sentinel-key",
            schemaVersion: SCAN_CACHE_SCHEMA_VERSION,
            cachedAt: new Date().toISOString(),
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
              scannedAt: new Date().toISOString()
            },
            deobfuscatedBySha256: {}
          }
        }
      })
    );

    const auditor = new ServiceWorkerAuditor();
    const report = await auditor.runAudit({
      customProfileDirs: [{ path: profileDir, engine: "chromium", browserName: "Chrome Test" }],
      noCache: true,
      scanCachePath
    });

    expect(report.workers).toHaveLength(2);
    const collided = report.workers.find(
      (w) => w.registration.origin === "https://collided.example"
    )!;
    expect(collided.registration.extractionStatus).toBe("extracted");
    expect(["HIGH", "CRITICAL"]).toContain(collided.scan.threatLevel);

    // Sentinel cache entry MUST NOT have been clobbered by noCache: true
    const cacheAfter = JSON.parse(await fs.readFile(scanCachePath, "utf8")) as {
      entries: Record<string, unknown>;
    };
    expect(cacheAfter.entries["sentinel-key"]).toBeDefined();
  });

  it("enforces running-profile lock check when force=false", async () => {
    if (process.platform === "win32") return;
    const root = await makeTempDir("sw-lock-check-");
    const profileDir = path.join(root, "locked-ff");
    await fs.mkdir(profileDir, { recursive: true });
    // Create live Firefox lock symlink pointing to our own running PID
    await fs.symlink(`127.0.1.1:+${process.pid}`, path.join(profileDir, "lock"));

    const blocker = new Tier1ReinstallBlocker();
    const res = await blocker.block(
      "https://locked.example",
      [
        {
          id: "p-lock",
          browserId: "firefox",
          browserName: "Firefox Test",
          engine: "gecko",
          channel: "custom",
          userDataDir: root,
          profileDir,
          profileName: "locked-ff",
          profileDisplayName: "locked-ff"
        }
      ],
      { force: false, blocklistPath: path.join(root, "blocklist.json") }
    );
    expect(res[0].success).toBe(false);
    expect(res[0].error).toContain("is running");
  });

  it("handles concurrent overlapping multi-threaded worker-pool scans without cross-talk", async () => {
    const pad = `// ${"x".repeat(20 * 1024)}\n`;
    const makeReg = (id: string, origin: string, code: string): ServiceWorkerRegistration => ({
      id,
      browserId: "chrome",
      browserName: "Chrome Test",
      engine: "chromium",
      profileDir: "/tmp/p",
      profileName: "Default",
      origin,
      scopeUrl: `${origin}/`,
      scriptUrl: `${origin}/sw.js`,
      storageLocator: {
        engine: "chromium",
        levelDbDir: "",
        scriptCacheDir: "",
        cacheStorageDir: "",
        registrationKeyHex: id,
        registrationId: id,
        versionId: id,
        originKey: origin,
        resourceIds: [id],
        resourceUrls: [`${origin}/sw.js`]
      },
      scripts: [
        {
          url: `${origin}/sw.js`,
          isMainScript: true,
          sizeBytes: Buffer.byteLength(code, "utf8"),
          sha256: id,
          rawCode: code,
          deobfuscationApplied: false
        }
      ],
      extractionStatus: "extracted",
      extractionNotes: []
    });

    // >= 3 registrations and >= 48 KB total triggers real Worker Thread pool
    const batchA = [
      makeReg("a1", "https://clean1.example", `${pad}self.addEventListener('install', () => {});`),
      makeReg(
        "a2",
        "https://evil1.example",
        `${pad}self.addEventListener('push', (e) => eval(e.data.text()));`
      ),
      makeReg("a3", "https://clean2.example", `${pad}self.addEventListener('activate', () => {});`)
    ];
    const batchB = [
      makeReg(
        "b1",
        "https://evil2.example",
        `${pad}self.addEventListener('push', (e) => new Function(e.data.text())());`
      ),
      makeReg("b2", "https://clean3.example", `${pad}self.addEventListener('install', () => {});`),
      makeReg("b3", "https://clean4.example", `${pad}self.addEventListener('activate', () => {});`)
    ];

    const [resA, resB] = await Promise.all([
      scanRegistrationsInParallel(batchA),
      scanRegistrationsInParallel(batchB)
    ]);

    expect(resA.map((r) => r.registration.id)).toEqual(["a1", "a2", "a3"]);
    expect(resA[0].scan.threatLevel).toBe("CLEAN");
    expect(["HIGH", "CRITICAL"]).toContain(resA[1].scan.threatLevel);
    expect(resA[2].scan.threatLevel).toBe("CLEAN");

    expect(resB.map((r) => r.registration.id)).toEqual(["b1", "b2", "b3"]);
    expect(["HIGH", "CRITICAL"]).toContain(resB[0].scan.threatLevel);
    expect(resB[1].scan.threatLevel).toBe("CLEAN");
    expect(resB[2].scan.threatLevel).toBe("CLEAN");
  });
});
