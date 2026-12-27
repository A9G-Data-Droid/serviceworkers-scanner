import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { checkProfileLock } from "../platform/process.js";
import { backupSingleFileToQuarantine } from "../remediation/quarantine.js";
import type {
  BlocklistRecord,
  BlockOperationResult,
  DiscoveredProfile,
  ReinstallBlocker
} from "../types/index.js";
import { normalizeOriginForBlocklist, readBlocklist, writeBlocklist } from "./blocklist-store.js";

/**
 * Formats an origin into Chromium's `content_settings.exceptions.cookies` key format:
 * e.g., `https://malicious.example:443,*` or `http://evil.local:80,*`
 */
export function formatChromiumCookieExceptionKey(originOrUrl: string): string {
  const u = new URL(originOrUrl);
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(
      `Tier-1 origin blocking only supports http(s) origins (received "${originOrUrl}").`
    );
  }
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  return `${u.protocol}//${u.hostname}:${port},*`;
}

function assertBlockableWebOrigin(originOrUrl: string): void {
  let u: URL;
  try {
    u = new URL(originOrUrl);
  } catch {
    throw new Error(`Invalid origin for Tier-1 blocking: "${originOrUrl}"`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(
      `Tier-1 origin blocking only supports http(s) origins (received "${originOrUrl}").`
    );
  }
}

/**
 * Returns Chromium's WebKit/Windows epoch timestamp in microseconds as a string.
 */
export function currentWebkitMicrosecondsString(): string {
  const WEBKIT_EPOCH_DIFF_US = 11644473600000000n;
  const nowUs = BigInt(Date.now()) * 1000n + WEBKIT_EPOCH_DIFF_US;
  return nowUs.toString();
}

async function fileExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function applyChromiumTier1Block(
  profileDir: string,
  origin: string,
  mode: "block" | "unblock",
  quarantineBaseDir?: string
): Promise<{ backupPath?: string }> {
  const prefsPath = path.join(profileDir, "Preferences");
  let prefs: Record<string, unknown> = {};
  let backupPath: string | undefined;

  const exists = await fileExists(prefsPath);
  if (!exists) {
    if (mode === "unblock") {
      return {};
    }
  } else {
    // Always back up the existing Preferences file BEFORE parsing or writing
    if (mode === "block") {
      backupPath = await backupSingleFileToQuarantine(
        prefsPath,
        "chromium-prefs",
        quarantineBaseDir
      );
    }
    const raw = await fs.readFile(prefsPath, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(
        `Refusing to overwrite corrupted Chromium Preferences (${prefsPath}): ${(err as Error).message}`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(
        `Refusing to overwrite unexpected Chromium Preferences structure (${prefsPath}).`
      );
    }
    prefs = parsed as Record<string, unknown>;
  }

  if (!prefs.profile || typeof prefs.profile !== "object") {
    prefs.profile = {};
  }
  const profileObj = prefs.profile as Record<string, unknown>;
  if (!profileObj.content_settings || typeof profileObj.content_settings !== "object") {
    profileObj.content_settings = {};
  }
  const contentSettings = profileObj.content_settings as Record<string, unknown>;
  if (!contentSettings.exceptions || typeof contentSettings.exceptions !== "object") {
    contentSettings.exceptions = {};
  }
  const exceptions = contentSettings.exceptions as Record<string, unknown>;
  if (!exceptions.cookies || typeof exceptions.cookies !== "object") {
    exceptions.cookies = {};
  }
  const cookies = exceptions.cookies as Record<string, unknown>;

  const exceptionKey = formatChromiumCookieExceptionKey(origin);
  if (mode === "block") {
    cookies[exceptionKey] = {
      last_modified: currentWebkitMicrosecondsString(),
      setting: 2 // CONTENT_SETTING_BLOCK
    };
  } else {
    delete cookies[exceptionKey];
    // Also clean up portless variant if present
    const altKey = `${normalizeOriginForBlocklist(origin)},*`;
    delete cookies[altKey];
  }

  const tmpPath = path.join(
    profileDir,
    `.Preferences.tmp.${crypto.randomBytes(6).toString("hex")}`
  );
  await fs.writeFile(tmpPath, JSON.stringify(prefs, null, 2), "utf8");
  await fs.rename(tmpPath, prefsPath);

  return { backupPath };
}

async function applyFirefoxTier1Block(
  profileDir: string,
  origin: string,
  mode: "block" | "unblock",
  quarantineBaseDir?: string
): Promise<{ backupPath?: string }> {
  const permsPath = path.join(profileDir, "permissions.sqlite");
  let backupPath: string | undefined;

  if (mode === "unblock" && !(await fileExists(permsPath))) {
    return {};
  }

  if (mode === "block") {
    backupPath = await backupSingleFileToQuarantine(permsPath, "firefox-perms", quarantineBaseDir);
  }

  const normalizedOrigin = normalizeOriginForBlocklist(origin);
  const db = new DatabaseSync(permsPath);
  try {
    // Ensure moz_perms exists if creating on a fresh profile fixture
    db.exec(`
      CREATE TABLE IF NOT EXISTS moz_perms (
        id INTEGER PRIMARY KEY,
        origin TEXT,
        type TEXT,
        permission INTEGER,
        expireType INTEGER,
        expireTime INTEGER,
        modificationTime INTEGER
      )
    `);

    if (mode === "block") {
      // Remove any prior cookie permission for this origin so we avoid duplicates
      db.prepare("DELETE FROM moz_perms WHERE origin = ? AND type = 'cookie'").run(
        normalizedOrigin
      );

      db.prepare(
        `INSERT INTO moz_perms (origin, type, permission, expireType, expireTime, modificationTime)
         VALUES (?, 'cookie', 2, 0, 0, ?)`
      ).run(normalizedOrigin, Date.now());
    } else {
      db.prepare(
        "DELETE FROM moz_perms WHERE origin = ? AND type = 'cookie' AND permission = 2"
      ).run(normalizedOrigin);
    }
  } finally {
    db.close();
  }

  return { backupPath };
}

/**
 * Tier 1 Profile-Level Re-Installation Blocker:
 * - Chromium: sets `profile.content_settings.exceptions.cookies["<origin>,*"].setting = 2`
 * - Gecko/Firefox: inserts `moz_perms` row `(origin, 'cookie', permission=2)` in `permissions.sqlite`
 *
 * Blocking cookies/site storage prevents the browser from installing or re-registering
 * Service Workers for that origin without requiring admin privileges or browser extensions.
 */
export class Tier1ReinstallBlocker implements ReinstallBlocker {
  async block(
    origin: string,
    profiles: DiscoveredProfile[],
    options?: {
      reason?: string;
      force?: boolean;
      blocklistPath?: string;
      quarantineBaseDir?: string;
    }
  ): Promise<BlockOperationResult[]> {
    assertBlockableWebOrigin(origin);
    const normalizedOrigin = normalizeOriginForBlocklist(origin);
    const results: BlockOperationResult[] = [];
    const existingRecords = await readBlocklist(options?.blocklistPath);

    let record = existingRecords.find((r) => r.origin === normalizedOrigin);
    if (!record) {
      record = {
        origin: normalizedOrigin,
        createdAt: new Date().toISOString(),
        reason: options?.reason,
        appliedProfiles: []
      };
      existingRecords.push(record);
    } else if (options?.reason) {
      record.reason = options.reason;
    }

    for (const profile of profiles) {
      if (!options?.force) {
        const lock = await checkProfileLock(profile.profileDir, profile.browserId, profile.engine);
        if (lock.locked) {
          results.push({
            origin: normalizedOrigin,
            profileDir: profile.profileDir,
            browserId: profile.browserId,
            engine: profile.engine,
            success: false,
            error: `Cannot write Tier-1 block while ${profile.browserName} is running. Close the browser and retry.`,
            runningProcesses: lock.processes
          });
          continue;
        }
      }

      try {
        const op =
          profile.engine === "chromium"
            ? await applyChromiumTier1Block(
                profile.profileDir,
                normalizedOrigin,
                "block",
                options?.quarantineBaseDir
              )
            : await applyFirefoxTier1Block(
                profile.profileDir,
                normalizedOrigin,
                "block",
                options?.quarantineBaseDir
              );

        const alreadyRecorded = record.appliedProfiles.some(
          (p) => p.profileDir === profile.profileDir
        );
        if (!alreadyRecorded) {
          record.appliedProfiles.push({
            browserId: profile.browserId,
            browserName: profile.browserName,
            engine: profile.engine,
            profileDir: profile.profileDir,
            appliedAt: new Date().toISOString()
          });
        }

        results.push({
          origin: normalizedOrigin,
          profileDir: profile.profileDir,
          browserId: profile.browserId,
          engine: profile.engine,
          success: true,
          quarantineBackupPath: op.backupPath
        });
      } catch (err) {
        results.push({
          origin: normalizedOrigin,
          profileDir: profile.profileDir,
          browserId: profile.browserId,
          engine: profile.engine,
          success: false,
          error: (err as Error).message
        });
      }
    }

    if (record.appliedProfiles.length > 0) {
      await writeBlocklist(existingRecords, options?.blocklistPath);
    }

    return results;
  }

  async unblock(
    origin: string,
    profiles: DiscoveredProfile[],
    options?: { force?: boolean; blocklistPath?: string }
  ): Promise<BlockOperationResult[]> {
    const normalizedOrigin = normalizeOriginForBlocklist(origin);
    const results: BlockOperationResult[] = [];
    const existingRecords = await readBlocklist(options?.blocklistPath);
    const record = existingRecords.find((r) => r.origin === normalizedOrigin);

    for (const profile of profiles) {
      if (!options?.force) {
        const lock = await checkProfileLock(profile.profileDir, profile.browserId, profile.engine);
        if (lock.locked) {
          results.push({
            origin: normalizedOrigin,
            profileDir: profile.profileDir,
            browserId: profile.browserId,
            engine: profile.engine,
            success: false,
            error: `Cannot unblock while ${profile.browserName} is running. Close the browser and retry.`,
            runningProcesses: lock.processes
          });
          continue;
        }
      }

      try {
        if (profile.engine === "chromium") {
          await applyChromiumTier1Block(profile.profileDir, normalizedOrigin, "unblock");
        } else {
          await applyFirefoxTier1Block(profile.profileDir, normalizedOrigin, "unblock");
        }

        if (record) {
          record.appliedProfiles = record.appliedProfiles.filter(
            (p) => p.profileDir !== profile.profileDir
          );
        }

        results.push({
          origin: normalizedOrigin,
          profileDir: profile.profileDir,
          browserId: profile.browserId,
          engine: profile.engine,
          success: true
        });
      } catch (err) {
        results.push({
          origin: normalizedOrigin,
          profileDir: profile.profileDir,
          browserId: profile.browserId,
          engine: profile.engine,
          success: false,
          error: (err as Error).message
        });
      }
    }

    const remaining = existingRecords.filter((r) => r.appliedProfiles.length > 0);
    await writeBlocklist(remaining, options?.blocklistPath);

    return results;
  }

  async listBlocked(options?: { blocklistPath?: string }): Promise<BlocklistRecord[]> {
    return readBlocklist(options?.blocklistPath);
  }
}
