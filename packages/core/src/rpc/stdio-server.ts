#!/usr/bin/env node
import readline from "node:readline";
import { ServiceWorkerAuditor } from "../auditor.js";
import { detectRunningBrowserProcesses } from "../platform/process.js";
import { getWasmSecurityInfo } from "../wasm/scanner-wasm.js";
import type {
  AuditReport,
  DiscoveredProfile,
  RemovalOptions,
  ScanOptions
} from "../types/index.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export class StdioRpcDispatcher {
  private readonly auditor = new ServiceWorkerAuditor();
  private lastReport: AuditReport | null = null;

  async handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse> {
    const id = req.id ?? null;
    const params = req.params ?? {};

    try {
      switch (req.method) {
        case "ping": {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              ok: true,
              version: "1.0.0",
              nodeVersion: process.version,
              platform: process.platform,
              scannerEngine: getWasmSecurityInfo()
            }
          };
        }

        case "audit.scan": {
          const report = await this.auditor.runAudit(params as ScanOptions);
          this.lastReport = report;
          return { jsonrpc: "2.0", id, result: report };
        }

        case "audit.refreshProfiles": {
          const profileDirs = Array.isArray(params.profileDirs)
            ? (params.profileDirs as string[])
            : [];
          const report = this.lastReport
            ? await this.auditor.refreshProfiles(
                this.lastReport,
                profileDirs,
                params as ScanOptions
              )
            : await this.auditor.runAudit(params as ScanOptions);
          this.lastReport = report;
          return { jsonrpc: "2.0", id, result: report };
        }

        case "worker.remove": {
          const workerIds = Array.isArray(params.workerIds)
            ? (params.workerIds as string[])
            : [];
          if (!this.lastReport) {
            throw new Error("No scan report in session. Run audit.scan first.");
          }
          const targets = this.lastReport.workers.filter((w) =>
            workerIds.includes(w.registration.id)
          );
          const opts: RemovalOptions = {
            blockAfterRemoval: Boolean(params.blockAfterRemoval),
            clearCacheStorage: Boolean(params.clearCacheStorage),
            force: Boolean(params.force),
            quarantineBaseDir:
              typeof params.quarantineBaseDir === "string"
                ? params.quarantineBaseDir
                : undefined,
            blocklistPath:
              typeof params.blocklistPath === "string"
                ? params.blocklistPath
                : undefined
          };
          const results = await this.auditor.removeWorkers(
            targets,
            opts,
            this.lastReport.profilesDiscovered
          );
          return { jsonrpc: "2.0", id, result: results };
        }

        case "worker.removeAll": {
          if (!this.lastReport) {
            throw new Error("No scan report in session. Run audit.scan first.");
          }
          const opts: RemovalOptions = {
            blockAfterRemoval: Boolean(params.blockAfterRemoval),
            clearCacheStorage: Boolean(params.clearCacheStorage),
            force: Boolean(params.force),
            quarantineBaseDir:
              typeof params.quarantineBaseDir === "string"
                ? params.quarantineBaseDir
                : undefined,
            blocklistPath:
              typeof params.blocklistPath === "string"
                ? params.blocklistPath
                : undefined
          };
          const results = await this.auditor.removeWorkers(
            this.lastReport.workers,
            opts,
            this.lastReport.profilesDiscovered
          );
          return { jsonrpc: "2.0", id, result: results };
        }

        case "blocker.block": {
          const origin = String(params.origin ?? "");
          if (!origin) throw new Error("origin is required");
          const profiles = await this.resolveTargetProfiles(
            params.profileDirs as string[] | undefined
          );
          const results = await this.auditor.blockOrigin(origin, profiles, {
            reason: typeof params.reason === "string" ? params.reason : undefined,
            force: Boolean(params.force),
            blocklistPath:
              typeof params.blocklistPath === "string"
                ? params.blocklistPath
                : undefined,
            quarantineBaseDir:
              typeof params.quarantineBaseDir === "string"
                ? params.quarantineBaseDir
                : undefined
          });
          return { jsonrpc: "2.0", id, result: results };
        }

        case "blocker.unblock": {
          const origin = String(params.origin ?? "");
          if (!origin) throw new Error("origin is required");
          const profiles = await this.resolveTargetProfiles(
            params.profileDirs as string[] | undefined
          );
          const results = await this.auditor.unblockOrigin(origin, profiles, {
            force: Boolean(params.force),
            blocklistPath:
              typeof params.blocklistPath === "string"
                ? params.blocklistPath
                : undefined
          });
          return { jsonrpc: "2.0", id, result: results };
        }

        case "blocker.list": {
          const list = await this.auditor.listBlocked({
            blocklistPath:
              typeof params.blocklistPath === "string"
                ? params.blocklistPath
                : undefined
          });
          return { jsonrpc: "2.0", id, result: list };
        }

        case "quarantine.list": {
          const list = await this.auditor.listQuarantine(
            typeof params.quarantineBaseDir === "string"
              ? params.quarantineBaseDir
              : undefined
          );
          return { jsonrpc: "2.0", id, result: list };
        }

        case "quarantine.restore": {
          const quarantineId = String(params.quarantineId ?? "");
          if (!quarantineId) throw new Error("quarantineId is required");
          const res = await this.auditor.restoreQuarantine(quarantineId, {
            baseDir:
              typeof params.quarantineBaseDir === "string"
                ? params.quarantineBaseDir
                : undefined,
            force: Boolean(params.force)
          });
          return { jsonrpc: "2.0", id, result: res };
        }

        case "processes.check": {
          const browserIds = Array.isArray(params.browserIds)
            ? (params.browserIds as string[])
            : undefined;
          const running = await detectRunningBrowserProcesses(browserIds);
          return { jsonrpc: "2.0", id, result: running };
        }

        default:
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32601,
              message: `Method not found: ${req.method}`
            }
          };
      }
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32000,
          message: (err as Error).message
        }
      };
    }
  }

  private async resolveTargetProfiles(
    profileDirs?: string[]
  ): Promise<DiscoveredProfile[]> {
    const known =
      this.lastReport?.profilesDiscovered ??
      (await this.auditor.discoverAllProfiles());
    if (!profileDirs || profileDirs.length === 0) {
      return known;
    }
    const set = new Set(profileDirs);
    return known.filter((p) => set.has(p.profileDir));
  }
}

export function startStdioRpcServer(): void {
  const dispatcher = new StdioRpcDispatcher();
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity
  });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    void (async () => {
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(trimmed) as JsonRpcRequest;
      } catch (err) {
        const parseErr: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32700,
            message: `Invalid JSON: ${(err as Error).message}`
          }
        };
        process.stdout.write(`${JSON.stringify(parseErr)}\n`);
        return;
      }
      const res = await dispatcher.handleRequest(req);
      process.stdout.write(`${JSON.stringify(res)}\n`);
    })();
  });
}

// Run automatically if invoked directly as the Tauri sidecar executable
const isDirectExecution =
  process.argv[1] &&
  (process.argv[1].endsWith("stdio-server.js") ||
    process.argv[1].endsWith("stdio-server.ts") ||
    process.argv[1].endsWith("sw-auditor-sidecar"));

if (isDirectExecution) {
  startStdioRpcServer();
}
