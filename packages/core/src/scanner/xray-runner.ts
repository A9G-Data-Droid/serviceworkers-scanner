import { AstAnalyser } from "@nodesecure/js-x-ray";
import type { CodeLocation, FindingSeverity, ScanFinding } from "../types/index.js";

interface XRayWarningMeta {
  title: string;
  severity: FindingSeverity;
  weight: number;
  description: string;
}

const XRAY_WARNING_MAP: Record<string, XRayWarningMeta> = {
  "obfuscated-code": {
    title: "Obfuscated JavaScript detected (js-x-ray)",
    severity: "HIGH",
    weight: 28,
    description:
      "js-x-ray identified an obfuscator signature (e.g., obfuscator.io, jsfuck, jjencode, or freejsobfuscator)."
  },
  "unsafe-stmt": {
    title: "Unsafe dynamic code evaluation (eval / Function)",
    severity: "HIGH",
    weight: 26,
    description:
      "Dynamic execution statement (`eval` or `Function` constructor) detected via AST & VariableTracer."
  },
  "encoded-literal": {
    title: "Encoded literal payload detected",
    severity: "MEDIUM",
    weight: 14,
    description: "Hexadecimal, base64, or obfuscated string literal detected in AST."
  },
  "shady-link": {
    title: "Suspicious / shady URL literal detected",
    severity: "HIGH",
    weight: 22,
    description: "Hardcoded URL with suspicious TLD, IP address, or shortener detected."
  },
  "unsafe-import": {
    title: "Dynamic or unsafe import detected",
    severity: "LOW",
    weight: 6,
    description: "Dynamic import or bundler module loader call detected."
  },
  "unsafe-assign": {
    title: "Suspicious global or prototype assignment",
    severity: "MEDIUM",
    weight: 14,
    description: "Assignment mutating sensitive global object or prototype chain detected."
  },
  "prototype-pollution": {
    title: "Prototype reference or guard detected",
    severity: "INFO",
    weight: 2,
    description:
      "Reference to __proto__ or prototype chain (often a sanitizer guard in bundled libraries)."
  },
  "monkey-patch": {
    title: "Prototype / built-in property patch",
    severity: "INFO",
    weight: 2,
    description: "Polyfill or prototype extension detected."
  },
  "weak-crypto": {
    title: "Weak cryptographic algorithm usage",
    severity: "INFO",
    weight: 2,
    description: "Weak crypto algorithm detected (code quality notice)."
  },
  "unsafe-regex": {
    title: "Potentially catastrophic backtracking regex (ReDoS)",
    severity: "INFO",
    weight: 2,
    description: "Regex pattern potentially vulnerable to backtracking (code quality notice)."
  },
  "short-identifiers": {
    title: "High density of 1-character obfuscated identifiers",
    severity: "LOW",
    weight: 6,
    description:
      "Script exhibits abnormally high ratio of short identifiers (common in minified bundles)."
  },
  "suspicious-literal": {
    title: "Suspicious high-entropy literal",
    severity: "LOW",
    weight: 6,
    description: "High-entropy string literal found (often config/base64 data in large bundles)."
  },
  "suspicious-file": {
    title: "Suspicious file heuristics triggered",
    severity: "MEDIUM",
    weight: 14,
    description: "File-level anomaly heuristics triggered by js-x-ray."
  },
  "data-exfiltration": {
    title: "Potential data exfiltration pattern",
    severity: "HIGH",
    weight: 28,
    description: "js-x-ray detected sensitive data access paired with outbound network transfer."
  }
};

function extractSnippet(code: string, line?: number): string | undefined {
  if (!line || line < 1) return undefined;
  const lines = code.split(/\r?\n/);
  const target = lines[line - 1];
  if (!target) return undefined;
  return target.trim().slice(0, 180);
}

function normalizeLocation(loc: unknown): CodeLocation | undefined {
  if (!loc || typeof loc !== "object") return undefined;
  // js-x-ray returns [[startLine, startCol], [endLine, endCol]] or { start: { line, column } }
  if (Array.isArray(loc) && Array.isArray(loc[0])) {
    const start = loc[0] as [number, number];
    const end = Array.isArray(loc[1]) ? (loc[1] as [number, number]) : undefined;
    return {
      line: Number(start[0]) || 1,
      column: Number(start[1]) || 0,
      endLine: end ? Number(end[0]) : undefined,
      endColumn: end ? Number(end[1]) : undefined
    };
  }
  const obj = loc as {
    start?: { line?: number; column?: number };
    end?: { line?: number; column?: number };
  };
  if (obj.start && typeof obj.start.line === "number") {
    return {
      line: obj.start.line,
      column: obj.start.column ?? 0,
      endLine: obj.end?.line,
      endColumn: obj.end?.column
    };
  }
  return undefined;
}

/**
 * Runs `@nodesecure/js-x-ray` AstAnalyser over a JavaScript source string
 * and returns normalized findings + collected URL/IP indicators.
 */
export function runJsXRay(
  scriptUrl: string,
  code: string,
  stage: "raw" | "deobfuscated"
): {
  findings: ScanFinding[];
  urls: string[];
  ips: string[];
} {
  const findings: ScanFinding[] = [];
  const urls = new Set<string>();
  const ips = new Set<string>();

  try {
    const analyser = new AstAnalyser();
    const report = analyser.analyse(code, {
      removeHTMLComments: true
    });

    const warnings = Array.isArray(report.warnings) ? report.warnings : [];
    // Deduplicate excessive identical encoded-literal / short-identifier warnings per script
    const countByKind = new Map<string, number>();

    for (let i = 0; i < warnings.length; i++) {
      const w = warnings[i] as {
        kind?: string;
        value?: string | null;
        location?: unknown;
      };
      const kind = String(w.kind ?? "unknown");
      if (kind === "parsing-error") continue;

      // Skip Node.js-only warnings that cannot apply inside browser Service Workers
      // (Service Workers have no `process.env`, no `fs` synchronous I/O, and no CJS `require()`)
      if (kind === "serialize-environment" || kind === "synchronous-io") {
        continue;
      }

      const valueStr = typeof w.value === "string" ? w.value : undefined;

      // Skip CJS/Webpack bundler module loader false positives (`e[a](r,r.exports,n)`)
      const isBundledRuntime =
        /\b__webpack_require__\b|loaded\s*:\s*!1\s*,\s*exports\s*:\s*\{\}|\.exports\s*=/.test(code);
      if (kind === "unsafe-import" && isBundledRuntime) {
        continue;
      }

      // Filter false-positive js-x-ray `shady-link` triggers on bare protocol prefix literals
      // (`"data:"`, `"blob:"`), local dev-server checks (`"https://localhost:"`), and
      // Google Closure's SafeUrl XSS sentinel (`about:invalid#zClosurez` / `about:blank`)
      if (
        kind === "shady-link" &&
        valueStr &&
        (/^(?:data|blob|http|https|javascript|about|chrome|moz-extension):\/?\/?$/i.test(
          valueStr.trim()
        ) ||
          /^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d*)?\/?$/i.test(valueStr.trim()) ||
          /^about:(?:blank|invalid(?:#[a-z0-9_-]+)?)$/i.test(valueStr.trim()))
      ) {
        continue;
      }

      // Filter short (< 16 char) `encoded-literal` false positives such as Google Wiz/Boq
      // 6-char experiment flag IDs ("bBA43d", "dd364d") or CSS hex colors.
      if (kind === "encoded-literal" && valueStr && valueStr.trim().length < 16) {
        continue;
      }

      const prevCount = countByKind.get(kind) ?? 0;
      if (prevCount >= 2) continue;
      countByKind.set(kind, prevCount + 1);

      let meta = XRAY_WARNING_MAP[kind] ?? {
        title: `js-x-ray warning: ${kind}`,
        severity: "LOW" as FindingSeverity,
        weight: 4,
        description: `Static AST warning "${kind}" reported by @nodesecure/js-x-ray.`
      };

      // In large multilingual bundles (> 32 KB), `trojan-source` almost always triggers on
      // legitimate RTL/BiDi i18n strings (Arabic/Hebrew UI labels) rather than obfuscation.
      if (kind === "obfuscated-code" && valueStr === "trojan-source") {
        meta = {
          title: "BiDi / RTL Unicode characters detected (trojan-source check)",
          severity: code.length > 32 * 1024 ? "LOW" : "MEDIUM",
          weight: code.length > 32 * 1024 ? 5 : 14,
          description:
            "File contains bidirectional Unicode characters (common in multilingual RTL UI bundles; review if unexpected)."
        };
      }

      const location = normalizeLocation(w.location);

      findings.push({
        id: `xray-${stage}-${kind}-${i}`,
        ruleId: `js-x-ray/${kind}`,
        title: meta.title,
        description: valueStr
          ? `${meta.description} (value: ${valueStr.slice(0, 120)})`
          : meta.description,
        severity: meta.severity,
        source: "js-x-ray",
        // Dampen repeated occurrences of the same warning kind
        weight: prevCount === 0 ? meta.weight : Math.max(2, Math.floor(meta.weight / 3)),
        scriptUrl,
        location,
        snippet: extractSnippet(code, location?.line),
        indicators: valueStr ? [valueStr] : undefined,
        analyzedStage: stage
      });
    }

    // Extract URLs/IPs collected by js-x-ray if present
    const collectables = (
      report as unknown as {
        collectables?: Map<string, Iterable<{ value?: string }>>;
      }
    ).collectables;
    if (collectables && typeof collectables.get === "function") {
      const urlSet = collectables.get("url");
      if (urlSet) {
        for (const item of urlSet) {
          if (item?.value) urls.add(item.value);
        }
      }
      const ipSet = collectables.get("ip");
      if (ipSet) {
        for (const item of ipSet) {
          if (item?.value) ips.add(item.value);
        }
      }
    }
  } catch {
    // Fallback if js-x-ray parser throws on malformed or non-module script;
    // Stage 4 SW probes and Stage 5 rules still analyze the script.
  }

  return {
    findings,
    urls: Array.from(urls),
    ips: Array.from(ips)
  };
}
