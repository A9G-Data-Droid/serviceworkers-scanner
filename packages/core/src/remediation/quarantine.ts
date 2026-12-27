import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { getDefaultQuarantineDir } from "../platform/paths.js";
import { checkProfileLock } from "../platform/process.js";
import type { AuditedServiceWorker, QuarantineEntry, RunningProcessInfo } from "../types/index.js";

async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function copyRecursive(src: string, dest: string): Promise<void> {
  const st = await fs.stat(src);
  if (st.isDirectory()) {
    await fs.mkdir(dest, { recursive: true });
    const entries = await fs.readdir(src, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === "LOCK") continue;
      await copyRecursive(path.join(src, entry.name), path.join(dest, entry.name));
    }
  } else {
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await fs.copyFile(src, dest);
  }
}

/**
 * Creates a reversible quarantine backup of all files/directories that will be modified
 * during a Service Worker removal.
 */
export async function createQuarantineBackup(
  worker: AuditedServiceWorker,
  targetPaths: string[],
  baseDir?: string
): Promise<QuarantineEntry> {
  const root = getDefaultQuarantineDir(baseDir);
  await fs.mkdir(root, { recursive: true });

  const id = `${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const backupDir = path.join(root, id);
  const filesDir = path.join(backupDir, "files");
  await fs.mkdir(filesDir, { recursive: true });

  const backedUpFiles: QuarantineEntry["files"] = [];

  for (let i = 0; i < targetPaths.length; i++) {
    const orig = targetPaths[i];
    const exists = await pathExists(orig);
    const relName = `${i}_${path.basename(orig)}`;
    const dest = path.join(filesDir, relName);

    if (exists) {
      await copyRecursive(orig, dest);
    }

    backedUpFiles.push({
      originalPath: orig,
      backupRelativePath: path.join("files", relName),
      existedBefore: exists
    });
  }

  const entry: QuarantineEntry = {
    id,
    createdAt: new Date().toISOString(),
    browserId: worker.registration.browserId,
    browserName: worker.registration.browserName,
    engine: worker.registration.engine,
    profileDir: worker.registration.profileDir,
    profileName: worker.registration.profileName,
    origin: worker.registration.origin,
    scopeUrl: worker.registration.scopeUrl,
    scriptUrl: worker.registration.scriptUrl,
    threatLevel: worker.scan.threatLevel,
    score: worker.scan.score,
    backupDir,
    files: backedUpFiles
  };

  await fs.writeFile(path.join(backupDir, "manifest.json"), JSON.stringify(entry, null, 2), "utf8");

  return entry;
}

/**
 * Backs up a single preferences/permissions file before Tier-1 blocking writes to it.
 */
export async function backupSingleFileToQuarantine(
  filePath: string,
  label: string,
  baseDir?: string
): Promise<string | undefined> {
  if (!(await pathExists(filePath))) return undefined;
  const root = path.join(getDefaultQuarantineDir(baseDir), "config-backups");
  await fs.mkdir(root, { recursive: true });
  const stamp = `${Date.now()}-${crypto.randomBytes(3).toString("hex")}`;
  const dest = path.join(root, `${label}-${stamp}-${path.basename(filePath)}`);
  await fs.copyFile(filePath, dest);
  return dest;
}

/**
 * Lists all saved quarantine entries, sorted newest first.
 */
export async function listQuarantineEntries(baseDir?: string): Promise<QuarantineEntry[]> {
  const root = getDefaultQuarantineDir(baseDir);
  if (!(await pathExists(root))) return [];

  const entries: QuarantineEntry[] = [];
  const dirents = await fs.readdir(root, { withFileTypes: true });
  for (const d of dirents) {
    if (!d.isDirectory() || d.name === "config-backups") continue;
    const manifestPath = path.join(root, d.name, "manifest.json");
    try {
      const raw = await fs.readFile(manifestPath, "utf8");
      const parsed = JSON.parse(raw) as QuarantineEntry;
      entries.push(parsed);
    } catch {
      // Skip incomplete backup directories
    }
  }

  return entries.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

/**
 * Restores a quarantined Service Worker backup back to its original browser profile paths.
 */
export async function restoreQuarantineEntry(
  quarantineId: string,
  options?: { baseDir?: string; force?: boolean }
): Promise<{
  success: boolean;
  entry?: QuarantineEntry;
  error?: string;
  runningProcesses?: RunningProcessInfo[];
}> {
  if (!/^[A-Za-z0-9_-]+$/.test(quarantineId)) {
    return { success: false, error: `Invalid quarantine ID "${quarantineId}".` };
  }
  const root = path.resolve(getDefaultQuarantineDir(options?.baseDir));
  const entryDir = path.resolve(root, quarantineId);
  if (!entryDir.startsWith(`${root}${path.sep}`)) {
    return { success: false, error: `Invalid quarantine ID "${quarantineId}".` };
  }
  const manifestPath = path.join(entryDir, "manifest.json");

  let entry: QuarantineEntry;
  try {
    const raw = await fs.readFile(manifestPath, "utf8");
    entry = JSON.parse(raw) as QuarantineEntry;
  } catch {
    return { success: false, error: `Quarantine entry "${quarantineId}" not found.` };
  }

  if (!options?.force) {
    const lock = await checkProfileLock(entry.profileDir, entry.browserId, entry.engine);
    if (lock.locked) {
      return {
        success: false,
        entry,
        error: `Cannot restore while ${entry.browserName} is running. Close the browser and retry.`,
        runningProcesses: lock.processes
      };
    }
  }

  for (const f of entry.files) {
    const backupSrc = path.join(entry.backupDir, f.backupRelativePath);
    if (!f.existedBefore) continue;
    if (!(await pathExists(backupSrc))) continue;

    const st = await fs.stat(backupSrc);
    if (st.isDirectory()) {
      await fs.rm(f.originalPath, { recursive: true, force: true });
      await copyRecursive(backupSrc, f.originalPath);
    } else {
      await fs.mkdir(path.dirname(f.originalPath), { recursive: true });
      await fs.copyFile(backupSrc, f.originalPath);
    }
  }

  entry.restoredAt = new Date().toISOString();
  await fs.writeFile(manifestPath, JSON.stringify(entry, null, 2), "utf8");

  return { success: true, entry };
}
