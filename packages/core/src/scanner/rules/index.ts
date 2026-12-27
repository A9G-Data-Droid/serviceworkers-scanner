import type { FindingSeverity, ScanFinding } from "../../types/index.js";

export interface SignatureRule {
  id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  weight: number;
  /** All regex patterns in `allOf` must match */
  allOf?: RegExp[];
  /** At least one regex pattern in `anyOf` must match */
  anyOf?: RegExp[];
  /** If any pattern in `noneOf` matches, the rule does not trigger */
  noneOf?: RegExp[];
}

export const BUILTIN_SW_RULES: readonly SignatureRule[] = [
  {
    id: "rule-shadow-worker-c2",
    title: "Shadow Workers C2 / Reverse-Proxy Service Worker signature",
    description:
      "Matches command-and-control polling, WebSocket relay, or remote script-eval proxy structures characteristic of Shadow Workers frameworks.",
    severity: "CRITICAL",
    weight: 55,
    allOf: [
      /\b(?:shadow[_-]?worker|c2[_-]?(?:url|host|server|poll)|command(?:Queue|Loop)|proxyFetch|evalPayload)\b/i
    ]
  },
  {
    id: "rule-shadow-worker-fetch-eval-loop",
    title: "Remote C2 fetch-and-eval polling loop",
    description:
      "Periodically fetches remote text payloads and executes them dynamically via eval/Function.",
    severity: "CRITICAL",
    weight: 55,
    allOf: [
      /\b(?:setInterval|addEventListener\s*\(\s*['"](?:push|fetch|message)['"])\b/,
      /\bfetch\s*\(/,
      /\b(?:eval|new\s+Function)\s*\(/
    ]
  },
  {
    id: "rule-magecart-skimmer-pattern",
    title: "Magecart / payment form skimmer exfiltration pattern",
    description:
      "Detects credit card / billing form interception combined with encoded outbound exfiltration (e.g., btoa/JSON beacon).",
    severity: "CRITICAL",
    weight: 55,
    allOf: [
      /\b(?:cardNumber|cc_number|card_num|cvv|cvc|expiry|billing_address|creditcard)\b/i,
      /\b(?:btoa|encodeURIComponent|JSON\.stringify)\b/,
      /\b(?:fetch|sendBeacon|WebSocket)\b/
    ]
  },
  {
    id: "rule-push-adware-loader",
    title: "Push-notification adware / click-hijack loader pattern",
    description:
      "Matches known push-spam adware patterns (monetization click-tracking endpoints, aggressive showNotification/openWindow redirect chains).",
    severity: "HIGH",
    weight: 35,
    allOf: [
      /\bshowNotification\b/,
      /\bopenWindow\b/,
      /\b(?:clickid|subid|zoneid|popunder|propeller|pushground|richpush|adcash|monetag)\b/i
    ]
  },
  {
    id: "rule-raw-ip-c2-endpoint",
    title: "Hardcoded raw IPv4 HTTP/WebSocket endpoint",
    description:
      "Service Worker communicates directly with a hardcoded public IPv4 address instead of a domain name.",
    severity: "HIGH",
    weight: 30,
    anyOf: [
      /(?:https?|wss?):\/\/(?!127\.0\.0\.1\b|0\.0\.0\.0\b|10\.\d+\.\d+\.\d+\b|192\.168\.\d+\.\d+\b|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|["'`])/i
    ]
  },
  {
    id: "rule-base64-eval-chain",
    title: "Base64-decoded dynamic execution chain",
    description:
      "Decodes a base64 payload with `atob()` and passes it directly into `eval()` or `Function()`.",
    severity: "CRITICAL",
    weight: 50,
    anyOf: [
      /\b(?:eval|Function)\s*\(\s*atob\s*\(/,
      /\batob\s*\([^)]{16,}\)\s*[\s\S]{0,80}\b(?:eval|new\s+Function)\s*\(/
    ]
  },
  {
    id: "rule-wasm-miner-stub",
    title: "Known cryptominer stub / Stratum pool protocol markers",
    description:
      "Matches Stratum mining protocol RPC methods or CryptoNight/RandomX WASM miner identifiers.",
    severity: "CRITICAL",
    weight: 55,
    anyOf: [
      /\b(?:stratum\+tcp|mining\.subscribe|mining\.authorize|mining\.submit|cryptonight_hash|randomx_calc_hash|coinhive\.min)\b/i
    ]
  },
  {
    id: "rule-obfuscator-self-defending",
    title: "Obfuscator self-defending / string-array rotator pattern",
    description:
      "Matches obfuscator.io string-array rotation (`_0x...` + `parseInt` shift loop) or regex self-defending trap.",
    severity: "HIGH",
    weight: 28,
    anyOf: [
      /\(\(\(.+\)\+\)\+\)\+/,
      /function\s+_0x[0-9a-f]{4,}\s*\([\s\S]{0,200}shift\s*\(\s*\)/i
    ]
  },
  {
    id: "rule-sw-cookie-theft-injection",
    title: "Injected script reading document.cookie or localStorage",
    description:
      "Service Worker contains embedded client-side payload strings referencing `document.cookie` or `localStorage` for injection into intercepted pages.",
    severity: "HIGH",
    weight: 34,
    allOf: [
      /\brespondWith\b/,
      /document\.cookie|localStorage\.getItem/
    ]
  }
];

function findMatchLocation(
  code: string,
  regex: RegExp
): { line: number; column: number; snippet: string; matchedText: string } | null {
  const m = regex.exec(code);
  if (!m || m.index === undefined) return null;
  const before = code.slice(0, m.index);
  const lines = before.split(/\r?\n/);
  const line = lines.length;
  const column = (lines[lines.length - 1] ?? "").length;
  const lineText = code.split(/\r?\n/)[line - 1] ?? m[0];
  return {
    line,
    column,
    snippet: lineText.trim().slice(0, 180),
    matchedText: m[0].slice(0, 120)
  };
}

/**
 * Evaluates the YARA-style rule pack against a script's raw or deobfuscated text.
 */
export function runSignatureRules(
  scriptUrl: string,
  code: string,
  stage: "raw" | "deobfuscated",
  rules: readonly SignatureRule[] = BUILTIN_SW_RULES
): ScanFinding[] {
  const findings: ScanFinding[] = [];

  for (const rule of rules) {
    if (rule.noneOf && rule.noneOf.some((r) => r.test(code))) {
      continue;
    }

    let firstMatchRegex: RegExp | null = null;

    if (rule.allOf && rule.allOf.length > 0) {
      const allMatched = rule.allOf.every((r) => r.test(code));
      if (!allMatched) continue;
      firstMatchRegex = rule.allOf[0];
    }

    if (rule.anyOf && rule.anyOf.length > 0) {
      const matched = rule.anyOf.find((r) => r.test(code));
      if (!matched) continue;
      firstMatchRegex = firstMatchRegex ?? matched;
    }

    const matchInfo = firstMatchRegex ? findMatchLocation(code, firstMatchRegex) : null;
    findings.push({
      id: `rule-${stage}-${rule.id}`,
      ruleId: rule.id,
      title: rule.title,
      description: rule.description,
      severity: rule.severity,
      source: "rule",
      weight: rule.weight,
      scriptUrl,
      location: matchInfo
        ? { line: matchInfo.line, column: matchInfo.column }
        : undefined,
      snippet: matchInfo?.snippet,
      indicators: matchInfo ? [matchInfo.matchedText] : undefined,
      analyzedStage: stage
    });
  }

  return findings;
}
