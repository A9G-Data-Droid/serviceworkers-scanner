import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ScanFinding, ScriptMetrics } from "../types/index.js";

interface ScannerWasmExports {
  memory: WebAssembly.Memory;
  wasm_alloc(size: number): number;
  wasm_dealloc(ptr: number, size: number): void;
  wasm_result_ptr(): number;
  wasm_result_len(): number;
  wasm_analyze_script(ptr: number, len: number): number;
  wasm_deobfuscate(ptr: number, len: number): number;
  wasm_parse_simple_cache(ptr: number, len: number): number;
  wasm_decompress_snappy_framed(ptr: number, len: number): number;
}

export interface WasmAnalyzeScriptResult {
  metrics: ScriptMetrics;
  deobfuscatedCode?: string | null;
  deobfuscationApplied: boolean;
  findings: ScanFinding[];
  urls: string[];
  ips: string[];
  backgroundTriggers: string[];
}

export interface WasmSimpleCacheResult {
  ok: boolean;
  key: string;
  httpHeadersRaw?: string;
  contentType?: string;
  contentEncoding?: string;
  stream1Offset: number;
  stream1Length: number;
  crcValid?: boolean;
}

export interface WasmSecurityInfo {
  engine: "rust-oxc-wasm";
  importCount: number;
  wasmPath: string;
  wasmSizeBytes: number;
}

interface LoadedWasm {
  module: WebAssembly.Module;
  exports: ScannerWasmExports;
  info: WasmSecurityInfo;
}

let cachedWasm: LoadedWasm | null = null;

export function initWasmFromPrecompiledModule(
  wasmModule: WebAssembly.Module,
  info: WasmSecurityInfo
): void {
  if (cachedWasm) return;
  const imports = WebAssembly.Module.imports(wasmModule);
  if (imports.length !== 0) {
    throw new Error(
      `Security violation: sw_scanner_wasm.wasm must have 0 host imports, found ${imports.length}`
    );
  }
  const instance = new WebAssembly.Instance(wasmModule, {});
  cachedWasm = {
    module: wasmModule,
    exports: instance.exports as unknown as ScannerWasmExports,
    info
  };
}

export function getCompiledWasmModule(): {
  module: WebAssembly.Module;
  info: WasmSecurityInfo;
} {
  const loaded = getWasm();
  return { module: loaded.module, info: loaded.info };
}

function resolveWasmBinaryPath(): string {
  if (process.env.SW_AUDITOR_WASM_PATH && fs.existsSync(process.env.SW_AUDITOR_WASM_PATH)) {
    return process.env.SW_AUDITOR_WASM_PATH;
  }

  const selfDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    // Compiled layout: packages/core/dist/wasm/scanner-wasm.js -> packages/core/wasm/sw_scanner_wasm.wasm
    path.resolve(selfDir, "../../wasm/sw_scanner_wasm.wasm"),
    // Source/Vitest layout: packages/core/src/wasm/scanner-wasm.ts -> packages/core/wasm/sw_scanner_wasm.wasm
    path.resolve(
      selfDir,
      "../../../scanner-wasm/target/wasm32-unknown-unknown/release/sw_scanner_wasm.wasm"
    )
  ];

  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }

  throw new Error(
    `Unable to locate Rust WASM scanner module (sw_scanner_wasm.wasm). Searched: ${candidates.join(", ")}. Run \`npm run build:wasm\`.`
  );
}

function getWasm(): LoadedWasm {
  if (cachedWasm) return cachedWasm;

  const wasmPath = resolveWasmBinaryPath();
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmModule = new WebAssembly.Module(wasmBytes);

  // Enforce airtight capability-free WASM sandbox: ZERO host imports allowed!
  const imports = WebAssembly.Module.imports(wasmModule);
  if (imports.length !== 0) {
    throw new Error(
      `Security violation: sw_scanner_wasm.wasm must have 0 host imports, found ${imports.length}: ${imports
        .map((i) => `${i.module}.${i.name}`)
        .join(", ")}`
    );
  }

  const instance = new WebAssembly.Instance(wasmModule, {});
  const exports = instance.exports as unknown as ScannerWasmExports;

  cachedWasm = {
    module: wasmModule,
    exports,
    info: {
      engine: "rust-oxc-wasm",
      importCount: imports.length,
      wasmPath,
      wasmSizeBytes: wasmBytes.length
    }
  };
  return cachedWasm;
}

function callWasmBytes(
  fn: (exports: ScannerWasmExports, ptr: number, len: number) => number,
  inputBytes: Uint8Array
): Buffer {
  const { exports } = getWasm();
  const len = inputBytes.length;
  const ptr = exports.wasm_alloc(len);
  if (!ptr) {
    throw new Error("WASM linear memory allocation failed");
  }

  try {
    new Uint8Array(exports.memory.buffer, ptr, len).set(inputBytes);
    const status = fn(exports, ptr, len);
    const outPtr = exports.wasm_result_ptr();
    const outLen = exports.wasm_result_len();
    // Copy result bytes out of WASM linear memory immediately before any further allocation
    const outCopy = Buffer.from(new Uint8Array(exports.memory.buffer, outPtr, outLen));
    if (status !== 0) {
      throw new Error(`Rust WASM error: ${outCopy.toString("utf8")}`);
    }
    return outCopy;
  } finally {
    exports.wasm_dealloc(ptr, len);
  }
}

export function getWasmSecurityInfo(): WasmSecurityInfo {
  return getWasm().info;
}

export function analyzeScriptWasm(input: {
  scriptUrl: string;
  registrationOrigin: string;
  code: string;
  enableDeobfuscation: boolean;
}): WasmAnalyzeScriptResult {
  const payload = Buffer.from(JSON.stringify(input), "utf8");
  const out = callWasmBytes((e, p, l) => e.wasm_analyze_script(p, l), payload);
  return JSON.parse(out.toString("utf8")) as WasmAnalyzeScriptResult;
}

export function deobfuscateWasm(code: string): { code: string; changed: boolean } {
  const payload = Buffer.from(JSON.stringify({ code }), "utf8");
  const out = callWasmBytes((e, p, l) => e.wasm_deobfuscate(p, l), payload);
  return JSON.parse(out.toString("utf8")) as { code: string; changed: boolean };
}

export function parseSimpleCacheWasm(buf: Buffer): WasmSimpleCacheResult {
  const out = callWasmBytes((e, p, l) => e.wasm_parse_simple_cache(p, l), buf);
  return JSON.parse(out.toString("utf8")) as WasmSimpleCacheResult;
}

export function decompressSnappyFramedWasm(buf: Buffer): Buffer {
  return callWasmBytes((e, p, l) => e.wasm_decompress_snappy_framed(p, l), buf);
}
