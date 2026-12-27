import { parentPort, workerData } from "node:worker_threads";
import type { ServiceWorkerRegistration } from "../types/index.js";
import {
  initWasmFromPrecompiledModule,
  type WasmSecurityInfo
} from "../wasm/scanner-wasm.js";
import { scanServiceWorkerRegistration } from "./pipeline.js";

interface WorkerInitData {
  wasmModule?: WebAssembly.Module;
  wasmInfo?: WasmSecurityInfo;
}

interface WorkerRequest {
  jobId: number;
  registration: ServiceWorkerRegistration;
  enableDeobfuscation: boolean;
}

const init = workerData as WorkerInitData | undefined;
if (init?.wasmModule && init?.wasmInfo) {
  initWasmFromPrecompiledModule(init.wasmModule, init.wasmInfo);
}

if (parentPort) {
  const port = parentPort;
  port.on("message", (msg: WorkerRequest) => {
    void (async () => {
      try {
        const scan = await scanServiceWorkerRegistration(msg.registration, {
          enableDeobfuscation: msg.enableDeobfuscation
        });
        port.postMessage({
          jobId: msg.jobId,
          ok: true,
          registration: msg.registration,
          scan
        });
      } catch (err) {
        port.postMessage({
          jobId: msg.jobId,
          ok: false,
          error: (err as Error).message
        });
      }
    })();
  });
}
