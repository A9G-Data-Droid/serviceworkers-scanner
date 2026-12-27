import { deobfuscateWasm } from "../wasm/scanner-wasm.js";

export interface DeobfuscationResult {
  code: string;
  changed: boolean;
  timedOut: boolean;
  error?: string;
}

/**
 * Pure-static Rust OXC AST deobfuscator executed inside a zero-import WebAssembly sandbox.
 * Performs ZERO JavaScript evaluation/execution (no `eval`, no V8 isolate, no `isolated-vm`).
 */
export async function safeDeobfuscate(
  code: string,
  _timeoutMs = 5000
): Promise<DeobfuscationResult> {
  try {
    const res = deobfuscateWasm(code);
    return {
      code: res.code,
      changed: res.changed,
      timedOut: false
    };
  } catch (err) {
    return {
      code,
      changed: false,
      timedOut: false,
      error: (err as Error).message
    };
  }
}
