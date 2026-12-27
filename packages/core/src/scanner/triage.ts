import type { ScanFinding, ScriptMetrics } from "../types/index.js";

const FRAMEWORK_SIGNATURES: Array<{ name: string; patterns: RegExp[] }> = [
  {
    name: "Workbox",
    patterns: [
      /\bworkbox[-_]?(?:core|precaching|routing|strategies|expiration|sw)\b/i,
      /\b__WB_MANIFEST\b/,
      /\bprecacheAndRoute\b/
    ]
  },
  {
    name: "Firebase Messaging",
    patterns: [
      /\bfirebase\.messaging\b/,
      /\bfirebase-messaging-sw\b/i,
      /\bonBackgroundMessage\b/
    ]
  },
  {
    name: "OneSignal",
    patterns: [/\bOneSignalSDKWorker\b/, /\bOneSignal\.SERVICE_WORKER\b/]
  },
  {
    name: "Angular NGSW",
    patterns: [/\bngsw-worker\b/i, /\bNGSW_VERSION\b/, /\bDriverReadyState\b/]
  },
  {
    name: "Vite/Next PWA",
    patterns: [/\b__SW_MANIFEST\b/, /\bnext-pwa\b/i, /\bvite-plugin-pwa\b/i]
  }
];

export function computeShannonEntropy(text: string): number {
  if (text.length === 0) return 0;
  const freq = new Map<number, number>();
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    freq.set(code, (freq.get(code) ?? 0) + 1);
  }
  let entropy = 0;
  const len = text.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

export function analyzeScriptTriage(
  scriptUrl: string,
  code: string
): {
  metrics: ScriptMetrics;
  findings: ScanFinding[];
  shouldDeobfuscate: boolean;
} {
  const lines = code.split(/\r?\n/);
  const lineCount = lines.length;
  const maxLineLength = lines.reduce((m, l) => Math.max(m, l.length), 0);
  const avgLineLength = lineCount > 0 ? Math.round(code.length / lineCount) : 0;
  const shannonEntropy = computeShannonEntropy(code);

  const hexMatches = code.match(/\\x[0-9a-fA-F]{2}/g);
  const unicodeMatches = code.match(/\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})/g);
  const hexEscapeCount = hexMatches ? hexMatches.length : 0;
  const unicodeEscapeCount = unicodeMatches ? unicodeMatches.length : 0;

  // Approximate string literal density
  const stringLiterals = code.match(/(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g) ?? [];
  const totalStringChars = stringLiterals.reduce((sum, s) => sum + s.length, 0);
  const stringDensity =
    code.length > 0 ? Math.round((totalStringChars / code.length) * 1000) / 1000 : 0;

  const detectedFrameworks: string[] = [];
  for (const fw of FRAMEWORK_SIGNATURES) {
    if (fw.patterns.some((p) => p.test(code))) {
      detectedFrameworks.push(fw.name);
    }
  }

  const isLikelyMinified =
    code.length > 500 && avgLineLength > 250 && maxLineLength > 500;

  const metrics: ScriptMetrics = {
    sizeBytes: Buffer.byteLength(code, "utf8"),
    lineCount,
    avgLineLength,
    maxLineLength,
    shannonEntropy,
    stringDensity,
    hexEscapeCount,
    unicodeEscapeCount,
    detectedFrameworks,
    isLikelyMinified
  };

  const findings: ScanFinding[] = [];

  if (hexEscapeCount >= 12 || unicodeEscapeCount >= 12) {
    findings.push({
      id: `triage-escapes-${scriptUrl}`,
      ruleId: "triage-heavy-string-escapes",
      title: "Heavy hex/unicode string escaping",
      description: `Script contains ${hexEscapeCount} hex escapes and ${unicodeEscapeCount} unicode escapes, commonly used to hide payloads or API names.`,
      severity: hexEscapeCount + unicodeEscapeCount >= 40 ? "HIGH" : "MEDIUM",
      source: "triage",
      weight: hexEscapeCount + unicodeEscapeCount >= 40 ? 22 : 12,
      scriptUrl,
      analyzedStage: "raw"
    });
  }

  // Flag abnormally high entropy (note: minified JS typically sits around 4.8-5.4; packed/base64 payloads exceed 5.85)
  if (shannonEntropy >= 5.95 && code.length >= 256) {
    findings.push({
      id: `triage-entropy-${scriptUrl}`,
      ruleId: "triage-high-entropy",
      title: "High Shannon entropy payload",
      description: `Script Shannon entropy is ${shannonEntropy.toFixed(2)} bits/char (size ${metrics.sizeBytes} bytes), indicating packed, encrypted, or heavily encoded data.`,
      severity: shannonEntropy >= 6.4 ? "MEDIUM" : "LOW",
      source: "triage",
      weight: shannonEntropy >= 6.4 ? 14 : 7,
      scriptUrl,
      analyzedStage: "raw"
    });
  }

  // Detect classic obfuscator.io / string-array / eval-packer markers to trigger Stage 2 deobfuscation
  const hasObfuscatorMarkers =
    /_0x[0-9a-f]{4,}/i.test(code) ||
    /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/i.test(code) ||
    /\[\s*["']\\x/i.test(code) ||
    /\b(?:atob|String\.fromCharCode)\s*\(/.test(code) ||
    hexEscapeCount >= 4 ||
    unicodeEscapeCount >= 4 ||
    /\['[a-z]+' *\+ *'[a-z]+'\]/i.test(code) ||
    /\["[a-z]+" *\+ *"[a-z]+"\]/i.test(code) ||
    shannonEntropy >= 5.75;

  return {
    metrics,
    findings,
    shouldDeobfuscate: hasObfuscatorMarkers && code.length <= 2 * 1024 * 1024
  };
}
