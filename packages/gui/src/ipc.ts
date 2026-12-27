import { invoke } from "@tauri-apps/api/core";
import type {
  AuditReportView,
  BlocklistRecordView,
  QuarantineEntryView
} from "./types";

export interface SidecarDiagnosticsView {
  nodeBin: string | null;
  nodeVersion: string | null;
  nodeError: string | null;
  nodeSearched: string[];
  sidecarPath: string | null;
  sidecarError: string | null;
  sidecarSearched: string[];
  sidecarRunning: boolean;
  recentStderr: string[];
  hints: string[];
}

/**
 * Formats any thrown error — including plain strings rejected by Tauri Rust commands —
 * so the UI never displays "undefined".
 */
export function formatIpcError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message || String(err);
  if (err && typeof err === "object") {
    const obj = err as Record<string, unknown>;
    if (typeof obj.message === "string" && obj.message.length > 0) {
      return obj.message;
    }
    try {
      return JSON.stringify(err);
    } catch {
      return String(err);
    }
  }
  return String(err);
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function callSidecar<T>(
  method: string,
  params: Record<string, unknown> = {}
): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(
      "Tauri IPC bridge is unavailable. Launch the compiled Tauri desktop app (not a regular browser tab) or use the terminal TUI (`npm start`)."
    );
  }
  return invoke<T>("rpc_call", { method, params });
}

export const sidecarApi = {
  getDiagnostics: async (): Promise<SidecarDiagnosticsView> => {
    if (!isTauriRuntime()) {
      throw new Error(
        "Not running inside the Tauri desktop host. Use the Tauri desktop app or run `npm start` for the terminal TUI."
      );
    }
    return invoke<SidecarDiagnosticsView>("get_sidecar_diagnostics");
  },
  ping: () => callSidecar<{ ok: boolean; version: string; nodeVersion: string }>("ping"),
  scan: (options: { browserFilter?: string[]; enableDeobfuscation?: boolean; noCache?: boolean } = {}) =>
    callSidecar<AuditReportView>("audit.scan", options),
  refreshProfiles: (profileDirs: string[]) =>
    callSidecar<AuditReportView>("audit.refreshProfiles", { profileDirs }),
  removeWorkers: (params: {
    workerIds: string[];
    blockAfterRemoval?: boolean;
    clearCacheStorage?: boolean;
  }) =>
    callSidecar<
      Array<{
        workerId: string;
        profileDir?: string;
        success: boolean;
        error?: string;
      }>
    >("worker.remove", params),
  removeAll: (params: { blockAfterRemoval?: boolean; clearCacheStorage?: boolean }) =>
    callSidecar<
      Array<{
        workerId: string;
        profileDir?: string;
        success: boolean;
        error?: string;
      }>
    >("worker.removeAll", params),
  blockOrigin: (origin: string, reason?: string) =>
    callSidecar<Array<{ origin: string; success: boolean; error?: string }>>(
      "blocker.block",
      {
        origin,
        reason
      }
    ),
  unblockOrigin: (origin: string) =>
    callSidecar<Array<{ origin: string; success: boolean; error?: string }>>(
      "blocker.unblock",
      {
        origin
      }
    ),
  listBlocked: () => callSidecar<BlocklistRecordView[]>("blocker.list"),
  listQuarantine: () => callSidecar<QuarantineEntryView[]>("quarantine.list"),
  restoreQuarantine: (quarantineId: string) =>
    callSidecar<{ success: boolean; error?: string }>("quarantine.restore", {
      quarantineId
    })
};
