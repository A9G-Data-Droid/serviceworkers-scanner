import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import type { DiscoveredProfile, DistributionChannel } from "../../types/index.js";

async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function isDirectory(p: string): Promise<boolean> {
  try {
    const st = await fs.stat(p);
    return st.isDirectory();
  } catch {
    return false;
  }
}

function makeProfileId(browserId: string, profileDir: string): string {
  return crypto
    .createHash("sha256")
    .update(`${browserId}|${profileDir}`)
    .digest("hex")
    .slice(0, 12);
}

interface LocalStateInfoCache {
  [profileDirName: string]: {
    name?: string;
    shortcut_name?: string;
  };
}

/**
 * Enumerates all Chromium-family profiles under a User Data directory.
 * Reads `Local State` (`profile.info_cache`) and falls back to scanning
 * `Default`, `Profile *`, or the root itself (e.g. Opera / custom `--profile-dir`).
 */
export async function discoverChromiumProfiles(
  userDataDir: string,
  browserId: string,
  browserName: string,
  channel: DistributionChannel,
  singleProfileRoot = false
): Promise<DiscoveredProfile[]> {
  if (!(await isDirectory(userDataDir))) {
    return [];
  }

  // If the passed directory itself looks like a single profile (Opera or custom --profile-dir)
  const hasRootSw = await isDirectory(path.join(userDataDir, "Service Worker"));
  const hasRootPrefs = await pathExists(path.join(userDataDir, "Preferences"));
  if (singleProfileRoot || hasRootSw || hasRootPrefs) {
    const profileName = path.basename(userDataDir);
    return [
      {
        id: makeProfileId(browserId, userDataDir),
        browserId,
        browserName,
        engine: "chromium",
        channel,
        userDataDir,
        profileDir: userDataDir,
        profileName,
        profileDisplayName: singleProfileRoot ? "Default" : profileName
      }
    ];
  }

  const discovered = new Map<string, DiscoveredProfile>();

  // 1. Parse Local State -> profile.info_cache
  const localStatePath = path.join(userDataDir, "Local State");
  let infoCache: LocalStateInfoCache = {};
  try {
    const raw = await fs.readFile(localStatePath, "utf8");
    const parsed = JSON.parse(raw) as {
      profile?: { info_cache?: LocalStateInfoCache };
    };
    if (parsed?.profile?.info_cache && typeof parsed.profile.info_cache === "object") {
      infoCache = parsed.profile.info_cache;
    }
  } catch {
    // Local State may not exist or may be partial
  }

  for (const [dirName, meta] of Object.entries(infoCache)) {
    const profileDir = path.join(userDataDir, dirName);
    if (!(await isDirectory(profileDir))) continue;
    discovered.set(profileDir, {
      id: makeProfileId(browserId, profileDir),
      browserId,
      browserName,
      engine: "chromium",
      channel,
      userDataDir,
      profileDir,
      profileName: dirName,
      profileDisplayName: meta?.name || meta?.shortcut_name || dirName
    });
  }

  // 2. Scan User Data directory for Default / Profile * / Guest Profile / System Profile
  try {
    const entries = await fs.readdir(userDataDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const name = entry.name;
      const isProfileCandidate =
        name === "Default" ||
        /^Profile \d+$/i.test(name) ||
        (await isDirectory(path.join(userDataDir, name, "Service Worker")));

      if (!isProfileCandidate) continue;
      const profileDir = path.join(userDataDir, name);
      if (discovered.has(profileDir)) continue;

      // Require Preferences or Service Worker directory to avoid false directories like Crashpad
      const hasMarker =
        (await pathExists(path.join(profileDir, "Preferences"))) ||
        (await isDirectory(path.join(profileDir, "Service Worker")));
      if (!hasMarker) continue;

      discovered.set(profileDir, {
        id: makeProfileId(browserId, profileDir),
        browserId,
        browserName,
        engine: "chromium",
        channel,
        userDataDir,
        profileDir,
        profileName: name,
        profileDisplayName: infoCache[name]?.name || name
      });
    }
  } catch {
    // Ignore unreadable dirs
  }

  return Array.from(discovered.values());
}
