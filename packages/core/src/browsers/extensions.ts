import fs from "node:fs/promises";
import path from "node:path";
import type { ExtensionInfo } from "../types/index.js";

/**
 * Well-known built-in / component extension IDs in Chromium & Brave whose manifests
 * live inside browser installation binaries rather than the user profile Extensions folder.
 */
const BUILTIN_CHROMIUM_EXTENSIONS: Record<string, string> = {
  mnojpmjdmbbfmejpflffifhffcmidifd: "Brave Extension (Shields)",
  odbfpeeihdkbihmopkbjmoonfanlbfcl: "Brave Wallet",
  nmmhkkegccagdldgiimedpiccmgmieda: "Chrome Web Store Payments",
  mhjfbmdgcfjbbpaeojofohoefgiehjai: "Chrome PDF Viewer",
  pkedcjkdefgpdelpbcmbmeomcjbeemfm: "Chrome Media Router (Cast)",
  ghbmnnjooekpmoecnnnilnnbdlolhkhi: "Google Docs Offline",
  aapocclcgogkmnckokdopfmhonfmgoek: "Google Slides",
  felcaaldnbdncclmgdcncolpebgiejap: "Google Sheets",
  aohghmighlieiainnegkcijnfilokake: "Google Docs",
  blpcfgokakmgnkcojhhkbfbldkacnbeo: "YouTube",
  pjkljhegncpnkpknbcohdijeoejaedia: "Gmail",
  ahfgeienlihckogmohjhadlkjgocpleb: "Chrome Web Store",
  neajdppkdcdipfabeoofebfddakdcjhd: "Google Network Speech",
  nkeimhogjdpnpccoofpliimaahmaaome: "Google Hangouts Services"
};

/**
 * Extracts the extension host/ID from a `chrome-extension://<id>/...` or
 * `moz-extension://<uuid>/...` URL.
 */
export function extractExtensionIdFromUrl(
  urlStr: string
): { scheme: "chrome-extension" | "moz-extension"; id: string } | null {
  try {
    const u = new URL(urlStr);
    if (u.protocol === "chrome-extension:" && u.hostname) {
      return { scheme: "chrome-extension", id: u.hostname.toLowerCase() };
    }
    if (u.protocol === "moz-extension:" && u.hostname) {
      return { scheme: "moz-extension", id: u.hostname.toLowerCase() };
    }
  } catch {
    // Fallback regex
    const m = /^(chrome-extension|moz-extension):\/\/([^/]+)/i.exec(urlStr.trim());
    if (m) {
      return {
        scheme: m[1].toLowerCase() as "chrome-extension" | "moz-extension",
        id: m[2].toLowerCase()
      };
    }
  }
  return null;
}

/**
 * Resolves Chrome i18n `__MSG_keyName__` placeholders from an extension's `_locales/` folder.
 */
async function resolveChromiumLocalizedName(
  rawName: string,
  extRootDir: string | undefined,
  defaultLocale?: string
): Promise<string> {
  const msgMatch = /^__MSG_([A-Za-z0-9_@]+)__$/.exec(rawName.trim());
  if (!msgMatch || !extRootDir) return rawName;

  const targetKeyLower = msgMatch[1].toLowerCase();
  const localeCandidates = [defaultLocale, "en", "en_US", "en-US", "en_GB"].filter(
    (v): v is string => Boolean(v)
  );

  // Also check any available locale directory if defaults don't match
  const localesDir = path.join(extRootDir, "_locales");
  try {
    const dirs = await fs.readdir(localesDir);
    for (const d of dirs) {
      if (!localeCandidates.includes(d)) localeCandidates.push(d);
    }
  } catch {
    return rawName;
  }

  for (const locale of localeCandidates) {
    const msgPath = path.join(localesDir, locale, "messages.json");
    try {
      const content = await fs.readFile(msgPath, "utf8");
      // Strip UTF-8 BOM if present
      const clean = content.replace(/^\uFEFF/, "");
      const parsed = JSON.parse(clean) as Record<string, { message?: string }>;
      for (const [k, v] of Object.entries(parsed)) {
        if (
          k.toLowerCase() === targetKeyLower &&
          typeof v?.message === "string" &&
          v.message.trim()
        ) {
          return v.message.trim();
        }
      }
    } catch {
      // Try next locale
    }
  }

  return rawName;
}

interface ChromiumExtensionPrefEntry {
  path?: string;
  manifest?: {
    name?: string;
    short_name?: string;
    version?: string;
    default_locale?: string;
  };
}

/**
 * Loads a map of `extensionId -> ExtensionInfo` for a Chromium-family profile
 * by reading `Preferences`, `Secure Preferences`, and `<profile>/Extensions/<id>/<ver>/manifest.json`.
 */
export async function loadChromiumExtensionMap(
  profileDir: string
): Promise<Map<string, ExtensionInfo>> {
  const map = new Map<string, ExtensionInfo>();

  // Seed with built-in component extensions
  for (const [id, name] of Object.entries(BUILTIN_CHROMIUM_EXTENSIONS)) {
    map.set(id, { id, name });
  }

  const extensionsDir = path.join(profileDir, "Extensions");

  // 1. Parse Preferences and Secure Preferences -> extensions.settings
  for (const prefFile of ["Preferences", "Secure Preferences"]) {
    try {
      const raw = await fs.readFile(path.join(profileDir, prefFile), "utf8");
      const json = JSON.parse(raw) as {
        extensions?: { settings?: Record<string, ChromiumExtensionPrefEntry> };
      };
      const settings = json?.extensions?.settings;
      if (!settings || typeof settings !== "object") continue;

      await Promise.all(
        Object.entries(settings).map(async ([extIdRaw, entry]) => {
          const id = extIdRaw.toLowerCase();
          const manifest = entry?.manifest;
          const rawName = manifest?.name || manifest?.short_name;
          if (!rawName) return;

          let extRootDir: string | undefined;
          if (entry.path) {
            extRootDir = path.isAbsolute(entry.path)
              ? entry.path
              : path.join(extensionsDir, entry.path);
          }

          const resolvedName = await resolveChromiumLocalizedName(
            rawName,
            extRootDir,
            manifest?.default_locale
          );
          map.set(id, {
            id,
            name: resolvedName,
            version: manifest?.version
          });
        })
      );
    } catch {
      // File may not exist or may be partial
    }
  }

  // 2. Scan <profile>/Extensions/<id>/<version>/manifest.json for any missing/unresolved entries
  try {
    const extDirs = await fs.readdir(extensionsDir, { withFileTypes: true });
    await Promise.all(
      extDirs
        .filter((d) => d.isDirectory())
        .map(async (d) => {
          const id = d.name.toLowerCase();
          const existing = map.get(id);
          if (existing && !existing.name.startsWith("__MSG_")) return;

          const extPath = path.join(extensionsDir, d.name);
          try {
            const versions = (await fs.readdir(extPath, { withFileTypes: true }))
              .filter((v) => v.isDirectory())
              .map((v) => v.name)
              .sort()
              .reverse();

            for (const ver of versions) {
              const verDir = path.join(extPath, ver);
              const manifestPath = path.join(verDir, "manifest.json");
              try {
                const raw = await fs.readFile(manifestPath, "utf8");
                const manifest = JSON.parse(raw.replace(/^\uFEFF/, "")) as {
                  name?: string;
                  short_name?: string;
                  version?: string;
                  default_locale?: string;
                };
                const rawName = manifest.name || manifest.short_name;
                if (rawName) {
                  const resolvedName = await resolveChromiumLocalizedName(
                    rawName,
                    verDir,
                    manifest.default_locale
                  );
                  map.set(id, {
                    id,
                    name: resolvedName,
                    version: manifest.version ?? ver
                  });
                  break;
                }
              } catch {
                // Try next version folder
              }
            }
          } catch {
            // Ignore unreadable extension dir
          }
        })
    );
  } catch {
    // Extensions directory may not exist
  }

  return map;
}

/**
 * Parses Firefox `prefs.js` for `user_pref("extensions.webextensions.uuids", "...");`
 * returning a map of `internalUuid (lowercase) -> addonId`.
 */
export function parseFirefoxWebExtensionUuidsFromPrefsJs(
  prefsJsContent: string
): Map<string, string> {
  const uuidToAddonId = new Map<string, string>();
  const re =
    /user_pref\s*\(\s*"extensions\.webextensions\.uuids"\s*,\s*"((?:\\.|[^"\\])*)"\s*\)\s*;/;
  const match = re.exec(prefsJsContent);
  if (!match) return uuidToAddonId;

  try {
    // Unescape the JS string literal first, then parse the inner JSON object
    const innerJsonStr = JSON.parse(`"${match[1]}"`) as string;
    const mapping = JSON.parse(innerJsonStr) as Record<string, string>;
    for (const [addonId, uuid] of Object.entries(mapping)) {
      if (typeof uuid === "string" && uuid.trim()) {
        const norm = uuid
          .trim()
          .replace(/^\{|\}$/g, "")
          .toLowerCase();
        uuidToAddonId.set(norm, addonId);
      }
    }
  } catch {
    // Malformed pref value
  }
  return uuidToAddonId;
}

interface FirefoxAddonEntry {
  id?: string;
  version?: string;
  defaultLocale?: { name?: string };
  locales?: Array<{ name?: string }>;
}

/**
 * Loads a map of `internalUuid -> ExtensionInfo` for a Gecko/Firefox profile
 * by combining `prefs.js` (`extensions.webextensions.uuids`) with `extensions.json`.
 */
export async function loadFirefoxExtensionMap(
  profileDir: string
): Promise<Map<string, ExtensionInfo>> {
  const map = new Map<string, ExtensionInfo>();

  const [prefsContent, extensionsJsonContent] = await Promise.all([
    fs.readFile(path.join(profileDir, "prefs.js"), "utf8").catch(() => ""),
    fs.readFile(path.join(profileDir, "extensions.json"), "utf8").catch(() => "")
  ]);

  const uuidToAddonId = parseFirefoxWebExtensionUuidsFromPrefsJs(prefsContent);

  const addonMeta = new Map<string, { name: string; version?: string }>();
  if (extensionsJsonContent) {
    try {
      const parsed = JSON.parse(extensionsJsonContent) as {
        addons?: FirefoxAddonEntry[];
      };
      if (Array.isArray(parsed?.addons)) {
        for (const addon of parsed.addons) {
          if (!addon?.id) continue;
          const name =
            addon.defaultLocale?.name || addon.locales?.find((l) => l?.name)?.name || addon.id;
          addonMeta.set(addon.id, { name, version: addon.version });
        }
      }
    } catch {
      // extensions.json malformed
    }
  }

  for (const [uuid, addonId] of uuidToAddonId.entries()) {
    const meta = addonMeta.get(addonId);
    map.set(uuid, {
      id: uuid,
      addonId,
      name: meta?.name ?? addonId,
      version: meta?.version
    });
  }

  return map;
}
