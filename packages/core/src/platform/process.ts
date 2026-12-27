import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import type { BrowserDefinition, RunningProcessInfo } from "../types/index.js";
import { BROWSER_REGISTRY, getBrowserDefinition } from "./browser-registry.js";

const execFileAsync = promisify(execFile);

export interface RawProcessEntry {
  pid: number;
  name: string;
  cmdline: string;
}

/**
 * Match a raw process list against one or more browser definitions.
 */
export function matchBrowserProcesses(
  processes: RawProcessEntry[],
  browserIds: string[] | undefined,
  platform: "linux" | "win32" | "darwin" = process.platform === "win32" ? "win32" : "linux"
): RunningProcessInfo[] {
  const targets: BrowserDefinition[] =
    browserIds && browserIds.length > 0
      ? browserIds
          .map((id) => getBrowserDefinition(id))
          .filter((b): b is BrowserDefinition => Boolean(b))
      : [...BROWSER_REGISTRY];

  const matches: RunningProcessInfo[] = [];

  for (const proc of processes) {
    const procNameLower = proc.name.toLowerCase();
    const cmdLower = proc.cmdline.toLowerCase();
    // Ignore our own auditor process or node test runners
    if (proc.pid === process.pid) continue;
    if (procNameLower === "node" || procNameLower === "node.exe") continue;

    for (const target of targets) {
      const names = platform === "win32" ? target.processNames.win32 : target.processNames.linux;
      const matched = names.some((candidate) => {
        const lower = candidate.toLowerCase();
        if (procNameLower === lower) return true;
        // Also check executable basename in cmdline
        const firstToken = cmdLower.split(/\s+/)[0] ?? "";
        const base = path.posix.basename(firstToken.replace(/\\/g, "/"));
        return base === lower;
      });
      if (matched) {
        matches.push({
          pid: proc.pid,
          name: proc.name,
          cmdline: proc.cmdline,
          matchedBrowserId: target.id
        });
        break;
      }
    }
  }

  return matches;
}

/**
 * Parse PowerShell ConvertTo-Json output from Get-CimInstance Win32_Process.
 */
export function parseWindowsProcessJson(jsonOutput: string): RawProcessEntry[] {
  const trimmed = jsonOutput.trim();
  if (!trimmed) return [];
  const parsed = JSON.parse(trimmed) as
    | { ProcessId?: number; Name?: string; CommandLine?: string | null }
    | Array<{ ProcessId?: number; Name?: string; CommandLine?: string | null }>;
  const list = Array.isArray(parsed) ? parsed : [parsed];
  return list
    .filter((p) => typeof p.ProcessId === "number" && typeof p.Name === "string")
    .map((p) => ({
      pid: p.ProcessId!,
      name: p.Name!,
      cmdline: p.CommandLine ?? p.Name!
    }));
}

async function listLinuxProcesses(): Promise<RawProcessEntry[]> {
  const entries: RawProcessEntry[] = [];
  let dirents: string[];
  try {
    dirents = await fs.readdir("/proc");
  } catch {
    return entries;
  }

  for (const entry of dirents) {
    if (!/^\d+$/.test(entry)) continue;
    const pid = Number.parseInt(entry, 10);
    try {
      const [commRaw, cmdlineRaw] = await Promise.all([
        fs.readFile(`/proc/${entry}/comm`, "utf8").catch(() => ""),
        fs.readFile(`/proc/${entry}/cmdline`, "utf8").catch(() => "")
      ]);
      const name = commRaw.trim();
      const cmdline = cmdlineRaw.replace(/\0+/g, " ").trim();
      if (name || cmdline) {
        entries.push({ pid, name: name || cmdline.split(" ")[0] || "", cmdline });
      }
    } catch {
      // Process may have exited between readdir and readFile
    }
  }
  return entries;
}

async function listWindowsProcesses(): Promise<RawProcessEntry[]> {
  try {
    const { stdout } = await execFileAsync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress"
      ],
      { maxBuffer: 16 * 1024 * 1024, timeout: 10000 }
    );
    return parseWindowsProcessJson(stdout);
  } catch {
    return [];
  }
}

export async function detectRunningBrowserProcesses(
  browserIds?: string[]
): Promise<RunningProcessInfo[]> {
  if (process.platform === "win32") {
    const raw = await listWindowsProcesses();
    return matchBrowserProcesses(raw, browserIds, "win32");
  }
  if (process.platform === "linux") {
    const raw = await listLinuxProcesses();
    return matchBrowserProcesses(raw, browserIds, "linux");
  }
  return [];
}

/**
 * Checks whether a Gecko profile has an active lock file (parent.lock / .parentlock)
 * or a Chromium profile has a SingletonLock, in addition to OS process checks.
 */
export async function checkProfileLock(
  profileDir: string,
  browserId: string,
  engine: "chromium" | "gecko"
): Promise<{ locked: boolean; processes: RunningProcessInfo[]; lockFiles: string[] }> {
  const processes = await detectRunningBrowserProcesses([browserId]);
  const lockFiles: string[] = [];

  if (engine === "gecko") {
    for (const candidate of ["parent.lock", ".parentlock", "lock"]) {
      const lockPath = path.join(profileDir, candidate);
      try {
        await fs.lstat(lockPath);
        // On Linux, `lock` is a symlink like 127.0.1.1:+<pid>; only treat as locked if process running or Windows parent.lock
        if (candidate === "lock" && process.platform !== "win32") {
          try {
            const linkTarget = await fs.readlink(lockPath);
            const pidMatch = /\+(\d+)$/.exec(linkTarget);
            if (pidMatch) {
              const pid = Number.parseInt(pidMatch[1], 10);
              try {
                process.kill(pid, 0);
                lockFiles.push(lockPath);
              } catch {
                // Stale lock symlink
              }
            }
          } catch {
            // Not a symlink
          }
        } else if (processes.length > 0) {
          lockFiles.push(lockPath);
        }
      } catch {
        // File does not exist
      }
    }
  } else {
    // Chromium SingletonLock lives in User Data parent dir
    const singletonLock = path.join(path.dirname(profileDir), "SingletonLock");
    try {
      await fs.lstat(singletonLock);
      if (processes.length > 0) {
        lockFiles.push(singletonLock);
      }
    } catch {
      // No lock
    }
  }

  return {
    locked: processes.length > 0 || lockFiles.length > 0,
    processes,
    lockFiles
  };
}
