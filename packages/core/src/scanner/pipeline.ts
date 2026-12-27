import type {
  ExtractedScript,
  ScanFinding,
  ScanResult,
  ScriptMetrics,
  ServiceWorkerRegistration
} from "../types/index.js";
import { analyzeScriptWasm } from "../wasm/scanner-wasm.js";
import { computeScanResult } from "./scorer.js";
import { runJsXRay } from "./xray-runner.js";

export interface PipelineOptions {
  enableDeobfuscation?: boolean;
}

/**
 * Runs the full 6-stage local malicious-JavaScript detection pipeline over all scripts
 * belonging to a discovered Service Worker registration.
 *
 * Security isolation:
 * - Stages 1 (Triage), 2 (Pure-Static OXC AST Deobfuscator), 4 (8 Service Worker OXC AST Probes),
 *   and 5 (Linear-time ReDoS-proof Rust regex rules) all execute inside a zero-import
 *   pure-Rust WebAssembly sandbox (`sw_scanner_wasm.wasm`, 0 host imports, 0 JS execution).
 * - Stage 3 (`@nodesecure/js-x-ray`) runs pure-static AST analysis (no JS execution).
 * - Zero external network calls.
 */
export async function scanServiceWorkerRegistration(
  registration: ServiceWorkerRegistration,
  options: PipelineOptions = {}
): Promise<ScanResult> {
  const enableDeobfuscation = options.enableDeobfuscation ?? true;

  const allFindings: ScanFinding[] = [];
  const metricsByUrl: Record<string, ScriptMetrics> = {};
  const allUrls = new Set<string>();
  const allIps = new Set<string>();
  const allBackgroundTriggers = new Set<string>();

  for (const script of registration.scripts) {
    scanSingleScript(
      script,
      registration.origin,
      enableDeobfuscation,
      allFindings,
      metricsByUrl,
      allUrls,
      allIps,
      allBackgroundTriggers
    );
  }

  return computeScanResult({
    extractionStatus: registration.extractionStatus,
    findings: allFindings,
    metrics: metricsByUrl,
    urls: allUrls,
    ips: allIps,
    backgroundTriggers: allBackgroundTriggers,
    registrationOrigin: registration.origin
  });
}

function scanSingleScript(
  script: ExtractedScript,
  registrationOrigin: string,
  enableDeobfuscation: boolean,
  allFindings: ScanFinding[],
  metricsByUrl: Record<string, ScriptMetrics>,
  allUrls: Set<string>,
  allIps: Set<string>,
  allBackgroundTriggers: Set<string>
): void {
  const code = script.rawCode;
  if (!code || code.trim().length === 0) return;

  // Stages 1, 2, 4, 5 executed inside zero-import Rust OXC WASM sandbox
  const wasmRes = analyzeScriptWasm({
    scriptUrl: script.url,
    registrationOrigin,
    code,
    enableDeobfuscation
  });

  metricsByUrl[script.url] = wasmRes.metrics;
  allFindings.push(...wasmRes.findings);
  for (const u of wasmRes.urls) allUrls.add(u);
  for (const ip of wasmRes.ips) allIps.add(ip);
  for (const trigger of wasmRes.backgroundTriggers ?? []) {
    allBackgroundTriggers.add(trigger);
  }

  let deobCode: string | null = null;
  if (wasmRes.deobfuscationApplied && wasmRes.deobfuscatedCode) {
    script.deobfuscatedCode = wasmRes.deobfuscatedCode;
    script.deobfuscationApplied = true;
    deobCode = wasmRes.deobfuscatedCode;
  }

  // Stage 3: Pure-static AST & Variable Tracing (@nodesecure/js-x-ray)
  // For scripts <= 512 KB, scan both raw and deobfuscated (if changed).
  // For large bundles (512 KB..1.5 MB), run js-x-ray once on the cleanest code to avoid double-parse lag.
  // Above 1.5 MB, rely on our Rust OXC WASM AST probes + linear-time regex rules (10-40x faster).
  const codeLen = code.length;
  if (codeLen <= 512 * 1024) {
    const xrayRaw = runJsXRay(script.url, code, "raw");
    allFindings.push(...xrayRaw.findings);
    for (const u of xrayRaw.urls) allUrls.add(u);
    for (const ip of xrayRaw.ips) allIps.add(ip);

    if (deobCode) {
      const xrayDeob = runJsXRay(script.url, deobCode, "deobfuscated");
      allFindings.push(...xrayDeob.findings);
      for (const u of xrayDeob.urls) allUrls.add(u);
      for (const ip of xrayDeob.ips) allIps.add(ip);
    }
  } else if (codeLen <= 1536 * 1024) {
    const targetCode = deobCode ?? code;
    const stage = deobCode ? "deobfuscated" : "raw";
    const xray = runJsXRay(script.url, targetCode, stage);
    allFindings.push(...xray.findings);
    for (const u of xray.urls) allUrls.add(u);
    for (const ip of xray.ips) allIps.add(ip);
  }
}

/**
 * Convenience helper to scan an arbitrary in-memory Service Worker script string
 * (ideal for corpus tests and CLI single-script analysis).
 */
export async function scanSourceCode(
  code: string,
  params?: {
    scriptUrl?: string;
    origin?: string;
    enableDeobfuscation?: boolean;
  }
): Promise<{ scan: ScanResult; script: ExtractedScript }> {
  const scriptUrl = params?.scriptUrl ?? "https://example.com/sw.js";
  const origin = params?.origin ?? "https://example.com";
  const script: ExtractedScript = {
    url: scriptUrl,
    isMainScript: true,
    sizeBytes: Buffer.byteLength(code, "utf8"),
    sha256: "",
    rawCode: code,
    deobfuscationApplied: false
  };

  const fakeReg: ServiceWorkerRegistration = {
    id: "inline-scan",
    browserId: "inline",
    browserName: "Inline",
    engine: "chromium",
    profileDir: "",
    profileName: "Inline",
    origin,
    scopeUrl: `${origin}/`,
    scriptUrl,
    storageLocator: {
      engine: "chromium",
      levelDbDir: "",
      scriptCacheDir: "",
      cacheStorageDir: "",
      registrationKeyHex: "",
      registrationId: "0",
      versionId: "0",
      originKey: origin,
      resourceIds: [],
      resourceUrls: [scriptUrl]
    },
    scripts: [script],
    extractionStatus: "extracted",
    extractionNotes: []
  };

  const scan = await scanServiceWorkerRegistration(fakeReg, {
    enableDeobfuscation: params?.enableDeobfuscation ?? true
  });
  return { scan, script };
}
