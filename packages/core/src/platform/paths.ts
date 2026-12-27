import os from "node:os";
import path from "node:path";

export function getAuditorDataDir(overrideDir?: string): string {
  if (overrideDir) return overrideDir;
  if (process.env.SW_AUDITOR_DATA_DIR) return process.env.SW_AUDITOR_DATA_DIR;
  if (process.platform === "win32") {
    const base = process.env.LOCALAPPDATA ?? path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "sw-auditor");
  }
  const xdgData = process.env.XDG_DATA_HOME ?? path.join(os.homedir(), ".local", "share");
  return path.join(xdgData, "sw-auditor");
}

export function getAuditorConfigDir(overrideDir?: string): string {
  if (overrideDir) return overrideDir;
  if (process.env.SW_AUDITOR_CONFIG_DIR) return process.env.SW_AUDITOR_CONFIG_DIR;
  if (process.platform === "win32") {
    const base = process.env.APPDATA ?? path.join(os.homedir(), "AppData", "Roaming");
    return path.join(base, "sw-auditor");
  }
  const xdgConfig = process.env.XDG_CONFIG_HOME ?? path.join(os.homedir(), ".config");
  return path.join(xdgConfig, "sw-auditor");
}

export function getDefaultQuarantineDir(overrideDir?: string): string {
  return overrideDir ?? path.join(getAuditorDataDir(), "quarantine");
}

export function getDefaultBlocklistPath(overridePath?: string): string {
  return overridePath ?? path.join(getAuditorConfigDir(), "blocklist.json");
}

export function getDefaultScanCachePath(overridePath?: string): string {
  if (overridePath) return overridePath;
  if (process.env.SW_AUDITOR_CACHE_PATH) return process.env.SW_AUDITOR_CACHE_PATH;
  if (process.platform === "win32") {
    const base = process.env.LOCALAPPDATA ?? path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "sw-auditor", "scan-cache.json");
  }
  const xdgCache = process.env.XDG_CACHE_HOME ?? path.join(os.homedir(), ".cache");
  return path.join(xdgCache, "sw-auditor", "scan-cache.json");
}
