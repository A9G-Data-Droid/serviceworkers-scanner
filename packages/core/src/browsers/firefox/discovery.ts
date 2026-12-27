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

interface ParsedIniProfile {
  name: string;
  isRelative: boolean;
  pathValue: string;
}

export function parseProfilesIni(content: string): ParsedIniProfile[] {
  const profiles: ParsedIniProfile[] = [];
  let current: Partial<ParsedIniProfile> | null = null;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith(";") || line.startsWith("#")) continue;

    if (line.startsWith("[") && line.endsWith("]")) {
      if (current?.pathValue) {
        profiles.push({
          name: current.name || path.basename(current.pathValue),
          isRelative: current.isRelative ?? true,
          pathValue: current.pathValue
        });
      }
      const section = line.slice(1, -1);
      current = section.startsWith("Profile") ? {} : null;
      continue;
    }

    if (!current) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();

    if (key === "name") current.name = val;
    else if (key === "isrelative") current.isRelative = val !== "0";
    else if (key === "path") current.pathValue = val;
  }

  if (current?.pathValue) {
    profiles.push({
      name: current.name || path.basename(current.pathValue),
      isRelative: current.isRelative ?? true,
      pathValue: current.pathValue
    });
  }

  return profiles;
}

/**
 * Discovers Gecko/Firefox-family profiles from `profiles.ini` plus fallback directory scanning.
 */
export async function discoverFirefoxProfiles(
  userDataDir: string,
  browserId: string,
  browserName: string,
  channel: DistributionChannel
): Promise<DiscoveredProfile[]> {
  if (!(await isDirectory(userDataDir))) {
    return [];
  }

  // If the passed dir itself is a Firefox profile (e.g. custom --profile-dir)
  if (
    (await pathExists(path.join(userDataDir, "serviceworker.txt"))) ||
    (await pathExists(path.join(userDataDir, "prefs.js"))) ||
    (await pathExists(path.join(userDataDir, "permissions.sqlite")))
  ) {
    const name = path.basename(userDataDir);
    return [
      {
        id: makeProfileId(browserId, userDataDir),
        browserId,
        browserName,
        engine: "gecko",
        channel,
        userDataDir,
        profileDir: userDataDir,
        profileName: name,
        profileDisplayName: name
      }
    ];
  }

  const discovered = new Map<string, DiscoveredProfile>();

  // 1. Parse profiles.ini
  const iniPath = path.join(userDataDir, "profiles.ini");
  try {
    const iniContent = await fs.readFile(iniPath, "utf8");
    const parsed = parseProfilesIni(iniContent);
    for (const p of parsed) {
      const normalizedRel = p.pathValue.replace(/\\/g, path.sep);
      const profileDir = p.isRelative
        ? path.resolve(userDataDir, normalizedRel)
        : path.resolve(normalizedRel);
      if (!(await isDirectory(profileDir))) continue;

      discovered.set(profileDir, {
        id: makeProfileId(browserId, profileDir),
        browserId,
        browserName,
        engine: "gecko",
        channel,
        userDataDir,
        profileDir,
        profileName: path.basename(profileDir),
        profileDisplayName: p.name
      });
    }
  } catch {
    // profiles.ini may be absent
  }

  // 2. Fallback scan of userDataDir and userDataDir/Profiles (Windows convention)
  const scanDirs = [userDataDir, path.join(userDataDir, "Profiles")];
  for (const dir of scanDirs) {
    if (!(await isDirectory(dir))) continue;
    try {
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const candidate = path.join(dir, entry.name);
        if (discovered.has(candidate)) continue;
        const hasMarker =
          (await pathExists(path.join(candidate, "serviceworker.txt"))) ||
          (await pathExists(path.join(candidate, "prefs.js"))) ||
          (await pathExists(path.join(candidate, "permissions.sqlite")));
        if (!hasMarker) continue;

        discovered.set(candidate, {
          id: makeProfileId(browserId, candidate),
          browserId,
          browserName,
          engine: "gecko",
          channel,
          userDataDir,
          profileDir: candidate,
          profileName: entry.name,
          profileDisplayName: entry.name
        });
      }
    } catch {
      // Ignore unreadable directories
    }
  }

  return Array.from(discovered.values());
}
