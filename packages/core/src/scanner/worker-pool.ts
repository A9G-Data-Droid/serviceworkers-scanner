import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { ScanResult, ServiceWorkerRegistration } from "../types/index.js";
import { getCompiledWasmModule } from "../wasm/scanner-wasm.js";
import { type PipelineOptions, scanServiceWorkerRegistration } from "./pipeline.js";

export interface ParallelScanItem {
  registration: ServiceWorkerRegistration;
  scan: ScanResult;
}

function resolveScanWorkerPath(): string | null {
  const selfDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(selfDir, "scan-worker.js"),
    path.resolve(selfDir, "../../dist/scanner/scan-worker.js")
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }
  return null;
}

// Persistent warm worker pool (unref'd so CLI exits immediately when idle,
// while Tauri sidecar Rescans pay 0ms thread/WASM startup cost!)
const warmWorkers: Worker[] = [];
let poolLock: Promise<void> = Promise.resolve();
let nextJobSeq = 1;

async function withPoolLock<T>(fn: () => Promise<T>): Promise<T> {
  const prev = poolLock;
  let release!: () => void;
  poolLock = new Promise<void>((resolve) => {
    release = resolve;
  });
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

function ensureWarmWorkers(workerPath: string, desiredCount: number): Worker[] {
  const { module: wasmModule, info: wasmInfo } = getCompiledWasmModule();
  while (warmWorkers.length < desiredCount) {
    const w = new Worker(workerPath, {
      workerData: { wasmModule, wasmInfo }
    });
    w.unref();
    warmWorkers.push(w);
  }
  return warmWorkers.slice(0, desiredCount);
}

export async function shutdownScanWorkerPool(): Promise<void> {
  const toClose = warmWorkers.splice(0, warmWorkers.length);
  await Promise.all(toClose.map((w) => w.terminate().catch(() => {})));
}

/**
 * Scans an array of extracted Service Worker registrations in parallel across
 * a multi-threaded Node.js Worker Thread pool sharing a pre-compiled zero-import
 * Rust OXC WebAssembly.Module.
 *
 * Uses Longest-Processing-Time-first ordering + dynamic work-stealing so large
 * bundles never block smaller Service Workers.
 */
export async function scanRegistrationsInParallel(
  registrations: ServiceWorkerRegistration[],
  options: PipelineOptions = {}
): Promise<ParallelScanItem[]> {
  if (registrations.length === 0) return [];

  const enableDeobfuscation = options.enableDeobfuscation ?? true;

  const indexedJobs = registrations
    .map((reg, index) => ({
      index,
      reg,
      totalBytes: reg.scripts.reduce((sum, s) => sum + s.sizeBytes, 0)
    }))
    .sort((a, b) => b.totalBytes - a.totalBytes);

  const totalBytesAll = indexedJobs.reduce((sum, j) => sum + j.totalBytes, 0);
  const workerPath = resolveScanWorkerPath();
  const cpuCount =
    typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length;

  // Avoid spawning worker threads for tiny workloads (< 48 KB total or < 3 scripts)
  const shouldUsePool =
    Boolean(workerPath) && cpuCount > 1 && registrations.length >= 3 && totalBytesAll >= 48 * 1024;

  if (!shouldUsePool || !workerPath) {
    const out: ParallelScanItem[] = [];
    for (const reg of registrations) {
      const scan = await scanServiceWorkerRegistration(reg, { enableDeobfuscation });
      out.push({ registration: reg, scan });
    }
    return out;
  }

  const desiredThreads = Math.min(
    Math.max(2, cpuCount - 1),
    registrations.length,
    Math.max(2, Math.ceil(totalBytesAll / (128 * 1024))),
    8
  );

  return withPoolLock(async () => {
    let pool: Worker[];
    try {
      pool = ensureWarmWorkers(workerPath, desiredThreads);
    } catch {
      const out: ParallelScanItem[] = [];
      for (const reg of registrations) {
        const scan = await scanServiceWorkerRegistration(reg, { enableDeobfuscation });
        out.push({ registration: reg, scan });
      }
      return out;
    }

    const results: Array<ParallelScanItem | undefined> = new Array(registrations.length);
    const jobIdToIndex = new Map<number, number>();
    let nextQueuePos = 0;

    // Ref active workers during the scan so event loop stays alive, then unref when idle
    for (const w of pool) w.ref();

    try {
      await new Promise<void>((resolve, reject) => {
        let completed = 0;
        let failed = false;

        const listeners: Array<{
          worker: Worker;
          onMsg: (msg: {
            jobId: number;
            ok: boolean;
            registration?: ServiceWorkerRegistration;
            scan?: ScanResult;
            error?: string;
          }) => void;
          onErr: (err: Error) => void;
          onExit: (code: number) => void;
        }> = [];

        const cleanupListeners = () => {
          for (const l of listeners) {
            l.worker.off("message", l.onMsg);
            l.worker.off("error", l.onErr);
            l.worker.off("exit", l.onExit);
          }
        };

        const evictWorker = (worker: Worker) => {
          const idx = warmWorkers.indexOf(worker);
          if (idx !== -1) warmWorkers.splice(idx, 1);
        };

        const dispatchNext = (worker: Worker) => {
          if (failed) return;
          const pos = nextQueuePos++;
          if (pos >= indexedJobs.length) return;
          const job = indexedJobs[pos];
          const jobId = nextJobSeq++;
          jobIdToIndex.set(jobId, job.index);
          worker.postMessage({
            jobId,
            registration: job.reg,
            enableDeobfuscation
          });
        };

        for (const worker of pool) {
          const onMsg = (msg: {
            jobId: number;
            ok: boolean;
            registration?: ServiceWorkerRegistration;
            scan?: ScanResult;
            error?: string;
          }) => {
            if (failed) return;
            const targetIndex = jobIdToIndex.get(msg.jobId);
            if (targetIndex === undefined) return;
            jobIdToIndex.delete(msg.jobId);

            if (!msg.ok || !msg.registration || !msg.scan) {
              failed = true;
              cleanupListeners();
              reject(new Error(msg.error ?? "Scan worker failed"));
              return;
            }
            results[targetIndex] = {
              registration: msg.registration,
              scan: msg.scan
            };
            completed++;
            if (completed === indexedJobs.length) {
              cleanupListeners();
              resolve();
            } else {
              dispatchNext(worker);
            }
          };

          const onErr = (err: Error) => {
            if (!failed) {
              failed = true;
              cleanupListeners();
              evictWorker(worker);
              void worker.terminate();
              reject(err);
            }
          };

          const onExit = (code: number) => {
            evictWorker(worker);
            if (!failed && completed < indexedJobs.length) {
              failed = true;
              cleanupListeners();
              reject(new Error(`Scan worker exited unexpectedly with code ${code}`));
            }
          };

          listeners.push({ worker, onMsg, onErr, onExit });
          worker.on("message", onMsg);
          worker.on("error", onErr);
          worker.on("exit", onExit);
          dispatchNext(worker);
        }
      });
    } finally {
      for (const w of pool) w.unref();
    }

    return results.filter((r): r is ParallelScanItem => Boolean(r));
  });
}
