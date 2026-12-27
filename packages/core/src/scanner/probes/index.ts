import type { ScanFinding } from "../../types/index.js";
import { analyzeScriptWasm } from "../../wasm/scanner-wasm.js";

/**
 * Runs all 8 Service Worker–specific AST probes inside the zero-import Rust OXC WASM sandbox.
 */
export function runServiceWorkerProbes(
  scriptUrl: string,
  registrationOrigin: string,
  code: string,
  _stage: "raw" | "deobfuscated"
): {
  findings: ScanFinding[];
  urls: string[];
  ips: string[];
} {
  const res = analyzeScriptWasm({
    scriptUrl,
    registrationOrigin,
    code,
    enableDeobfuscation: false
  });
  return {
    findings: res.findings.filter((f) => f.source === "sw-probe"),
    urls: res.urls,
    ips: res.ips
  };
}
