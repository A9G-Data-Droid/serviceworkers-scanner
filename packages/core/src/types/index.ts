export type BrowserEngine = "chromium" | "gecko";

export type PlatformKind = "linux" | "win32" | "darwin";

export type ThreatLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "CLEAN" | "UNEXTRACTED";

export type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type FindingSource = "triage" | "deobfuscator" | "js-x-ray" | "sw-probe" | "rule";

export type DistributionChannel = "native" | "flatpak" | "snap" | "custom";

export interface BrowserDefinition {
  id: string;
  name: string;
  engine: BrowserEngine;
  processNames: {
    linux: string[];
    win32: string[];
  };
  linuxPaths: Array<{
    channel: DistributionChannel;
    relativeToHome: string;
  }>;
  windowsPaths: Array<{
    envVar: "LOCALAPPDATA" | "APPDATA";
    relativePath: string;
  }>;
  /** Opera uses the root folder itself as the profile directory instead of Default/Profile N */
  singleProfileRoot?: boolean;
}

export interface DiscoveredProfile {
  id: string;
  browserId: string;
  browserName: string;
  engine: BrowserEngine;
  channel: DistributionChannel;
  userDataDir: string;
  profileDir: string;
  profileName: string;
  profileDisplayName: string;
}

export interface ExtractedScript {
  url: string;
  isMainScript: boolean;
  resourceId?: string;
  contentType?: string;
  contentEncoding?: string;
  sizeBytes: number;
  sha256: string;
  rawCode: string;
  deobfuscatedCode?: string;
  deobfuscationApplied: boolean;
  deobfuscationTimedOut?: boolean;
  extractionError?: string;
}

export interface ExtensionInfo {
  /** Extension ID (32-char Chromium ID or Firefox internal UUID) */
  id: string;
  /** Resolved human-readable display name (localized if __MSG_...__ was used) */
  name: string;
  /** Firefox add-on ID (e.g. uBlock0@raymondhill.net) if different from internal UUID */
  addonId?: string;
  version?: string;
}

export interface ServiceWorkerRegistration {
  /** Deterministic unique ID across browser + profile + engine-specific key */
  id: string;
  browserId: string;
  browserName: string;
  engine: BrowserEngine;
  profileDir: string;
  profileName: string;
  origin: string;
  scopeUrl: string;
  scriptUrl: string;
  /** Populated when this Service Worker belongs to a chrome-extension:// or moz-extension:// */
  extensionInfo?: ExtensionInfo;
  registrationId?: string;
  versionId?: string;
  isActive?: boolean;
  hasFetchHandler?: boolean;
  lastUpdateCheckTime?: string;
  /** Engine-specific locator metadata needed for surgical removal */
  storageLocator: ChromiumStorageLocator | FirefoxStorageLocator;
  scripts: ExtractedScript[];
  extractionStatus: "extracted" | "partial" | "unextracted";
  extractionNotes: string[];
}

export interface ChromiumStorageLocator {
  engine: "chromium";
  levelDbDir: string;
  scriptCacheDir: string;
  cacheStorageDir: string;
  registrationKeyHex: string;
  registrationId: string;
  versionId: string;
  originKey: string;
  resourceIds: string[];
  resourceUrls: string[];
}

export interface FirefoxStorageLocator {
  engine: "gecko";
  registrarFile: string;
  originDir: string;
  cacheDir: string;
  principalLine: string;
  scope: string;
  activeCacheName: string;
  waitingCacheName: string;
  morgueBodyIds: string[];
}

export interface CodeLocation {
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
}

export interface ScanFinding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  source: FindingSource;
  weight: number;
  scriptUrl: string;
  location?: CodeLocation;
  snippet?: string;
  indicators?: string[];
  /** Whether finding came from deobfuscated or raw source */
  analyzedStage?: "raw" | "deobfuscated";
}

export interface ScriptMetrics {
  sizeBytes: number;
  lineCount: number;
  avgLineLength: number;
  maxLineLength: number;
  shannonEntropy: number;
  stringDensity: number;
  hexEscapeCount: number;
  unicodeEscapeCount: number;
  detectedFrameworks: string[];
  isLikelyMinified: boolean;
}

export interface ScanResult {
  score: number;
  threatLevel: ThreatLevel;
  findings: ScanFinding[];
  indicatorsOfCompromise: {
    urls: string[];
    ips: string[];
    domains: string[];
  };
  metrics: Record<string, ScriptMetrics>;
  benignDampingApplied: boolean;
  benignFrameworks: string[];
  /** True when AST analysis detected handlers that wake/execute when you are NOT on the website */
  runsInBackground: boolean;
  /** Specific off-site/background wake triggers detected (e.g. "push", "periodicsync", "sync", "ext:alarms") */
  backgroundTriggers: string[];
  scannedAt: string;
}

export interface AuditedServiceWorker {
  registration: ServiceWorkerRegistration;
  scan: ScanResult;
  isBlockedTier1: boolean;
}

export interface AuditReport {
  generatedAt: string;
  platform: PlatformKind;
  profilesDiscovered: DiscoveredProfile[];
  workers: AuditedServiceWorker[];
  summary: {
    totalWorkers: number;
    byThreatLevel: Record<ThreatLevel, number>;
    byBrowser: Record<string, number>;
    blockedOriginsCount: number;
    backgroundWorkersCount: number;
    scanCacheHits?: number;
    scanCacheMisses?: number;
    durationMs?: number;
  };
  errors: Array<{
    browserId?: string;
    profileDir?: string;
    message: string;
  }>;
}

export interface RunningProcessInfo {
  pid: number;
  name: string;
  cmdline: string;
  matchedBrowserId: string;
}

export interface QuarantineEntry {
  id: string;
  createdAt: string;
  browserId: string;
  browserName: string;
  engine: BrowserEngine;
  profileDir: string;
  profileName: string;
  origin: string;
  scopeUrl: string;
  scriptUrl: string;
  threatLevel: ThreatLevel;
  score: number;
  backupDir: string;
  files: Array<{
    originalPath: string;
    backupRelativePath: string;
    existedBefore: boolean;
  }>;
  restoredAt?: string;
}

export interface RemovalOptions {
  /** Also clear origin CacheStorage (Chromium) */
  clearCacheStorage?: boolean;
  /** Also apply Tier-1 reinstall block after removal */
  blockAfterRemoval?: boolean;
  /** Bypass running-browser check (ONLY for tests or explicit --force) */
  force?: boolean;
  /** Custom quarantine base directory */
  quarantineBaseDir?: string;
  /** Custom blocklist path */
  blocklistPath?: string;
}

export interface RemovalResult {
  workerId: string;
  origin: string;
  scopeUrl: string;
  browserId: string;
  profileDir: string;
  success: boolean;
  quarantineId?: string;
  blockedTier1?: boolean;
  error?: string;
  runningProcesses?: RunningProcessInfo[];
}

export interface BlocklistRecord {
  origin: string;
  createdAt: string;
  reason?: string;
  appliedProfiles: Array<{
    browserId: string;
    browserName: string;
    engine: BrowserEngine;
    profileDir: string;
    appliedAt: string;
  }>;
}

export interface BlockOperationResult {
  origin: string;
  profileDir: string;
  browserId: string;
  engine: BrowserEngine;
  success: boolean;
  quarantineBackupPath?: string;
  error?: string;
  runningProcesses?: RunningProcessInfo[];
}

export interface ReinstallBlocker {
  block(
    origin: string,
    profiles: DiscoveredProfile[],
    options?: {
      reason?: string;
      force?: boolean;
      blocklistPath?: string;
      quarantineBaseDir?: string;
    }
  ): Promise<BlockOperationResult[]>;
  unblock(
    origin: string,
    profiles: DiscoveredProfile[],
    options?: { force?: boolean; blocklistPath?: string }
  ): Promise<BlockOperationResult[]>;
  listBlocked(options?: { blocklistPath?: string }): Promise<BlocklistRecord[]>;
}

export interface ScanOptions {
  customProfileDirs?: Array<{
    path: string;
    engine?: BrowserEngine;
    browserName?: string;
  }>;
  browserFilter?: string[];
  enableDeobfuscation?: boolean;
  blocklistPath?: string;
  /** Skip content-hash scan cache and force re-analysis of every script */
  noCache?: boolean;
  /** Optional custom path for persistent SHA-256 scan cache file */
  scanCachePath?: string;
}

export const THREAT_LEVEL_ORDER: Record<ThreatLevel, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNEXTRACTED: 4,
  CLEAN: 5
};
