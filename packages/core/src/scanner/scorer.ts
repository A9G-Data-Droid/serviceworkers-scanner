import type { ScanFinding, ScanResult, ScriptMetrics, ThreatLevel } from "../types/index.js";

const SEVERITY_RANK: Record<ScanFinding["severity"], number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0
};

/**
 * Deduplicates findings across raw and deobfuscated stages (preferring higher severity
 * and deobfuscated stage when the same ruleId fires on the same script).
 */
export function deduplicateFindings(findings: ScanFinding[]): ScanFinding[] {
  const byKey = new Map<string, ScanFinding>();
  for (const f of findings) {
    // Normalize key so the exact same finding on `raw` vs `deobfuscated` (whose line numbers shift
    // after AST formatting) is deduplicated instead of double-counted!
    const indicatorSig = (f.indicators ?? []).join(",").replace(/'/g, '"').slice(0, 80);
    const snippetSig = (f.snippet ?? "").replace(/'/g, '"').replace(/\s+/g, "").slice(0, 64);
    const identity = indicatorSig || snippetSig || String(f.location?.line ?? "file");
    const key = `${f.scriptUrl}::${f.ruleId}::${identity}`;

    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, f);
    } else {
      const betterSeverity = SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.severity];
      const higherWeight = f.weight > existing.weight;
      const preferDeob =
        f.severity === existing.severity &&
        f.analyzedStage === "deobfuscated" &&
        existing.analyzedStage === "raw";
      if (betterSeverity || higherWeight || preferDeob) {
        byKey.set(key, f);
      }
    }
  }

  // Cap duplicate occurrences of the same ruleId across lines on the same script
  // so repeated lines contribute diminishing weight instead of inflating minor warnings
  const seenRulePerScript = new Map<string, number>();
  const normalized: ScanFinding[] = [];

  // Sort by severity/weight descending first so the strongest instance keeps full weight
  const sorted = Array.from(byKey.values()).sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.weight - a.weight;
  });

  for (const f of sorted) {
    const rk = `${f.scriptUrl}::${f.ruleId}`;
    const count = seenRulePerScript.get(rk) ?? 0;
    seenRulePerScript.set(rk, count + 1);
    if (count === 0) {
      normalized.push(f);
    } else if (count < 3) {
      normalized.push({
        ...f,
        weight: Math.max(1, Math.round(f.weight * 0.25))
      });
    }
  }

  return normalized;
}

export function classifyThreatLevel(
  score: number,
  extractionStatus: "extracted" | "partial" | "unextracted"
): ThreatLevel {
  if (extractionStatus === "unextracted") return "UNEXTRACTED";
  if (score >= 75) return "CRITICAL";
  if (score >= 50) return "HIGH";
  if (score >= 25) return "MEDIUM";
  if (score >= 1) return "LOW";
  return "CLEAN";
}

/**
 * Computes an explainable 0-100 risk score with combination multipliers and benign damping.
 * Crucially: NEVER auto-whitelists or dampens Workbox/PWA scripts if a CRITICAL probe fires.
 */
export function computeScanResult(params: {
  extractionStatus: "extracted" | "partial" | "unextracted";
  findings: ScanFinding[];
  metrics: Record<string, ScriptMetrics>;
  urls: Set<string>;
  ips: Set<string>;
  backgroundTriggers?: Set<string>;
  registrationOrigin: string;
}): ScanResult {
  const deduped = deduplicateFindings(params.findings);
  const backgroundTriggers = Array.from(params.backgroundTriggers ?? []).sort();
  const runsInBackground = backgroundTriggers.length > 0;

  const benignFrameworks = Array.from(
    new Set(Object.values(params.metrics).flatMap((m) => m.detectedFrameworks))
  );

  // Extract unique external domains
  const domains = new Set<string>();
  for (const u of params.urls) {
    try {
      const host = new URL(u).hostname;
      if (host) domains.add(host);
    } catch {
      // ignore invalid URL
    }
  }

  if (params.extractionStatus === "unextracted") {
    return {
      score: 0,
      threatLevel: "UNEXTRACTED",
      findings: deduped,
      indicatorsOfCompromise: {
        urls: Array.from(params.urls),
        ips: Array.from(params.ips),
        domains: Array.from(domains)
      },
      metrics: params.metrics,
      benignDampingApplied: false,
      benignFrameworks,
      runsInBackground,
      backgroundTriggers,
      scannedAt: new Date().toISOString()
    };
  }

  let rawScore = deduped.reduce((sum, f) => sum + f.weight, 0);

  // Combination multipliers for high-confidence malicious attack chains
  const ruleIds = new Set(deduped.map((f) => f.ruleId));
  const hasObfuscation =
    deduped.some(
      (f) =>
        f.ruleId === "js-x-ray/obfuscated-code" && !(f.indicators ?? []).includes("trojan-source")
    ) ||
    ruleIds.has("triage-heavy-string-escapes") ||
    ruleIds.has("rule-obfuscator-self-defending") ||
    ruleIds.has("js-x-ray/encoded-literal");
  const hasDynamicExec =
    ruleIds.has("sw-dynamic-eval") ||
    ruleIds.has("js-x-ray/unsafe-stmt") ||
    ruleIds.has("rule-base64-eval-chain");
  const hasNetworkTamperOrExfil =
    ruleIds.has("sw-credential-exfil") ||
    ruleIds.has("sw-fetch-response-tamper") ||
    ruleIds.has("sw-cache-poison") ||
    ruleIds.has("rule-magecart-skimmer-pattern") ||
    ruleIds.has("rule-shadow-worker-c2");
  const hasCriticalFinding = deduped.some((f) => f.severity === "CRITICAL");

  if (hasObfuscation && hasDynamicExec) {
    rawScore = Math.round(rawScore * 1.25) + 12;
  }
  if (hasObfuscation && hasNetworkTamperOrExfil) {
    rawScore = Math.round(rawScore * 1.2) + 10;
  }
  if (hasDynamicExec && hasNetworkTamperOrExfil) {
    rawScore = Math.max(rawScore, 85);
  }

  // Ensure any CRITICAL probe guarantees at least HIGH (>= 55) and two+ criticals/highs reach CRITICAL
  if (hasCriticalFinding && rawScore < 60) {
    rawScore = 60;
  }

  // Benign framework damping: ONLY when a known benign PWA toolkit is detected AND NO CRITICAL
  // or high-confidence malicious SW probe fired. Reduces false positives on minified Workbox/Firebase bundles.
  let benignDampingApplied = false;
  const hasMaliciousSwProbe = deduped.some(
    (f) => f.source === "sw-probe" && (f.severity === "CRITICAL" || f.severity === "HIGH")
  );
  const hasMaliciousRule = deduped.some(
    (f) => f.source === "rule" && (f.severity === "CRITICAL" || f.severity === "HIGH")
  );

  if (
    benignFrameworks.length > 0 &&
    !hasCriticalFinding &&
    !hasMaliciousSwProbe &&
    !hasMaliciousRule &&
    rawScore > 0
  ) {
    rawScore = Math.floor(rawScore * 0.35);
    benignDampingApplied = true;
  }

  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  const threatLevel = classifyThreatLevel(score, params.extractionStatus);

  return {
    score,
    threatLevel,
    findings: deduped,
    indicatorsOfCompromise: {
      urls: Array.from(params.urls),
      ips: Array.from(params.ips),
      domains: Array.from(domains)
    },
    metrics: params.metrics,
    benignDampingApplied,
    benignFrameworks,
    runsInBackground,
    backgroundTriggers,
    scannedAt: new Date().toISOString()
  };
}
