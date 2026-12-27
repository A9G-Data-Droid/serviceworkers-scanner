export type ThreatLevel =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "CLEAN"
  | "UNEXTRACTED";

export interface ExtractedScriptView {
  url: string;
  isMainScript: boolean;
  sizeBytes: number;
  sha256: string;
  rawCode: string;
  deobfuscatedCode?: string;
  deobfuscationApplied: boolean;
}

export interface ScanFindingView {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  source: string;
  weight: number;
  scriptUrl: string;
  location?: { line: number; column: number };
  snippet?: string;
  analyzedStage?: "raw" | "deobfuscated";
}

export interface ExtensionInfoView {
  id: string;
  name: string;
  addonId?: string;
  version?: string;
}

export interface AuditedWorkerView {
  registration: {
    id: string;
    browserId: string;
    browserName: string;
    engine: "chromium" | "gecko";
    profileDir: string;
    profileName: string;
    origin: string;
    scopeUrl: string;
    scriptUrl: string;
    extensionInfo?: ExtensionInfoView;
    extractionStatus: "extracted" | "partial" | "unextracted";
    extractionNotes?: string[];
    scripts: ExtractedScriptView[];
  };
  scan: {
    score: number;
    threatLevel: ThreatLevel;
    findings: ScanFindingView[];
    indicatorsOfCompromise: {
      urls: string[];
      ips: string[];
      domains: string[];
    };
    benignFrameworks: string[];
    benignDampingApplied: boolean;
  };
  isBlockedTier1: boolean;
}

export interface AuditReportView {
  generatedAt: string;
  platform: string;
  profilesDiscovered: Array<{
    id: string;
    browserId: string;
    browserName: string;
    engine: "chromium" | "gecko";
    profileDir: string;
    profileDisplayName: string;
  }>;
  workers: AuditedWorkerView[];
  summary: {
    totalWorkers: number;
    byThreatLevel: Record<ThreatLevel, number>;
    byBrowser: Record<string, number>;
    blockedOriginsCount: number;
    scanCacheHits?: number;
    scanCacheMisses?: number;
    durationMs?: number;
  };
  errors: Array<{ browserId?: string; profileDir?: string; message: string }>;
}

export interface QuarantineEntryView {
  id: string;
  createdAt: string;
  browserName: string;
  origin: string;
  scopeUrl: string;
  threatLevel: ThreatLevel;
  score: number;
  restoredAt?: string;
}

export interface BlocklistRecordView {
  origin: string;
  createdAt: string;
  reason?: string;
  appliedProfiles: Array<{
    browserId: string;
    browserName: string;
    engine: "chromium" | "gecko";
    profileDir: string;
  }>;
}
