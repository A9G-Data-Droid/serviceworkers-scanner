import type { Dirent } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const SKIPPED_LOCK_NAMES = new Set([
  "LOCK",
  "SingletonLock",
  "SingletonCookie",
  "SingletonSocket",
  "parent.lock",
  ".parentlock",
  "lock"
]);

export interface TempSnapshot {
  rootDir: string;
  dispose(): Promise<void>;
}

export async function createTempSnapshotDir(prefix = "sw-auditor-snap-"): Promise<TempSnapshot> {
  const rootDir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  return {
    rootDir,
    async dispose() {
      await fs.rm(rootDir, { recursive: true, force: true }).catch(() => {});
    }
  };
}

/**
 * Recursively copies a directory into a snapshot destination, skipping lock files
 * and tolerating transient ENOENT / EBUSY errors that happen when a browser is live.
 */
export async function snapshotDirectory(
  srcDir: string,
  destDir: string,
  options?: { maxDepth?: number; skipNames?: Set<string> }
): Promise<{ copiedFiles: number; skippedFiles: number }> {
  const maxDepth = options?.maxDepth ?? 12;
  const skipNames = options?.skipNames ?? SKIPPED_LOCK_NAMES;
  let copiedFiles = 0;
  let skippedFiles = 0;

  async function copyRec(currentSrc: string, currentDest: string, depth: number): Promise<void> {
    if (depth > maxDepth) return;
    let entries: Dirent[];
    try {
      entries = await fs.readdir(currentSrc, { withFileTypes: true });
    } catch {
      return;
    }

    await fs.mkdir(currentDest, { recursive: true });

    for (const entry of entries) {
      if (skipNames.has(entry.name)) {
        skippedFiles++;
        continue;
      }
      const srcPath = path.join(currentSrc, entry.name);
      const destPath = path.join(currentDest, entry.name);

      if (entry.isDirectory()) {
        await copyRec(srcPath, destPath, depth + 1);
      } else if (entry.isFile()) {
        try {
          await fs.copyFile(srcPath, destPath);
          copiedFiles++;
        } catch {
          // File may have been rotated or locked by live browser
          skippedFiles++;
        }
      }
    }
  }

  await copyRec(srcDir, destDir, 0);
  return { copiedFiles, skippedFiles };
}

/**
 * Copies a single file into destination, returning true if copied.
 */
export async function snapshotFile(srcPath: string, destPath: string): Promise<boolean> {
  try {
    await fs.mkdir(path.dirname(destPath), { recursive: true });
    await fs.copyFile(srcPath, destPath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Snapshots a SQLite database together with its -wal and -shm companions so
 * read-only queries see consistent recent transactions even while Firefox runs.
 */
export async function snapshotSqliteWithWal(
  sqlitePath: string,
  destDir: string
): Promise<string | null> {
  const baseName = path.basename(sqlitePath);
  const destDb = path.join(destDir, baseName);
  const copiedMain = await snapshotFile(sqlitePath, destDb);
  if (!copiedMain) return null;

  await Promise.all([
    snapshotFile(`${sqlitePath}-wal`, `${destDb}-wal`),
    snapshotFile(`${sqlitePath}-shm`, `${destDb}-shm`)
  ]);
  return destDb;
}
