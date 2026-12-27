import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";

export interface FirefoxRegistrarEntry {
  /** Raw lines belonging to this record (without trailing '#') so atomic rewrites preserve untouched records verbatim */
  rawLines: string[];
  principalLine: string;
  origin: string;
  originAttributesSuffix: string;
  scope: string;
  scriptSpec: string;
  activeCacheName: string;
  waitingCacheName: string;
  lastUpdateTime?: string;
}

export interface ParsedServiceWorkerTxt {
  versionLine: string;
  versionNumber: number;
  entries: FirefoxRegistrarEntry[];
}

const UUID_REGEX =
  /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i;

/**
 * Extracts base origin and originAttributes suffix (e.g., `^partitionKey=...`)
 * from a Gecko principal line in serviceworker.txt.
 */
function parsePrincipalLine(principalLine: string): {
  origin: string;
  originAttributesSuffix: string;
} {
  // Formats observed across Firefox versions:
  //   "https://example.com"
  //   "https://example.com^partitionKey=%28https%2Cexample.com%29"
  //   "^userContextId=1,https://example.com" (legacy v7)
  const trimmed = principalLine.trim();
  const caretIdx = trimmed.indexOf("^");
  if (caretIdx > 0) {
    return {
      origin: trimmed.slice(0, caretIdx),
      originAttributesSuffix: trimmed.slice(caretIdx)
    };
  }
  if (trimmed.startsWith("^") && trimmed.includes(",")) {
    const commaIdx = trimmed.indexOf(",");
    return {
      origin: trimmed.slice(commaIdx + 1),
      originAttributesSuffix: trimmed.slice(0, commaIdx)
    };
  }
  return { origin: trimmed, originAttributesSuffix: "" };
}

/**
 * Converts an origin + optional Gecko originAttributes suffix into the
 * sanitized directory name under `<profile>/storage/default/`.
 * E.g. `https://example.com:8443` -> `https+++example.com+8443`
 */
export function originToGeckoStorageDirName(
  origin: string,
  originAttributesSuffix = ""
): string {
  // Firefox QuotaManager replaces ':', '/', and other special chars in origin with '+'
  const sanitizedOrigin = origin
    .replace("://", "+++")
    .replace(/:/g, "+")
    .replace(/\//g, "+");
  return `${sanitizedOrigin}${originAttributesSuffix}`;
}

/**
 * Parses Firefox `serviceworker.txt` across versions (v7 through v11+).
 *
 * File structure:
 *   <version_number>
 *   <principal_or_suffix_line>
 *   <scope>
 *   <scriptSpec>
 *   ... (version-dependent lines: currentWorkerHandlesFetch, activeCacheName UUID, waitingCacheName, timestamps, etc.)
 *   #
 *   <next record...>
 *   #
 */
export function parseServiceWorkerTxt(content: string): ParsedServiceWorkerTxt {
  const lines = content.split(/\r?\n/);
  if (lines.length === 0) {
    return { versionLine: "11", versionNumber: 11, entries: [] };
  }

  let idx = 0;
  while (idx < lines.length && lines[idx].trim() === "") {
    idx++;
  }
  const versionLine = (lines[idx] ?? "11").trim();
  const versionNumber = Number.parseInt(versionLine, 10) || 11;
  idx++;

  const entries: FirefoxRegistrarEntry[] = [];
  let currentBlock: string[] = [];

  function flushBlock(block: string[]): void {
    const nonEmpty = block.filter((l) => l.length > 0);
    if (nonEmpty.length < 3) return;

    // Locate scope and scriptSpec (first two http(s) URLs after principal line)
    let principalLine = block[0]?.trim() ?? "";
    let scope = "";
    let scriptSpec = "";

    // In v8+, line 0 is suffix (possibly empty!), line 1 is scope, line 2 is scriptSpec.
    // Wait: in Firefox ServiceWorkerRegistrar.cpp:
    //   line 0: suffix (e.g. "" or "^userContextId=1" or "https://origin" in some formats)
    //   line 1: scope (e.g. "https://example.com/")
    //   line 2: scriptSpec (e.g. "https://example.com/sw.js")
    // Let's handle BOTH formats cleanly!
    const l0 = (block[0] ?? "").trim();
    const l1 = (block[1] ?? "").trim();
    const l2 = (block[2] ?? "").trim();

    const urlSchemeRe = /^(?:https?|moz-extension|chrome-extension):\/\//i;

    if (urlSchemeRe.test(l1) && urlSchemeRe.test(l2)) {
      // Standard Firefox v8-v11 format: line0 = suffix (may be "" or "^..." or origin), line1 = scope, line2 = scriptSpec
      scope = l1;
      scriptSpec = l2;
      if (urlSchemeRe.test(l0)) {
        principalLine = l0;
      } else {
        try {
          const u = new URL(scope);
          principalLine = `${u.origin}${l0}`;
        } catch {
          principalLine = l0;
        }
      }
    } else if (urlSchemeRe.test(l0) && urlSchemeRe.test(l1)) {
      // Variant where line0 = scope/origin, line1 = scriptSpec
      scope = l0;
      scriptSpec = l1;
      try {
        principalLine = new URL(scope).origin;
      } catch {
        principalLine = l0;
      }
    } else {
      // Heuristic scan for URLs in block
      const urls = block.map((l) => l.trim()).filter((l) => urlSchemeRe.test(l));
      scope = urls[0] ?? "";
      scriptSpec = urls[1] ?? urls[0] ?? "";
      if (!principalLine && scope) {
        try {
          principalLine = new URL(scope).origin;
        } catch {
          principalLine = scope;
        }
      }
    }

    if (!scope && !scriptSpec) return;

    const { origin, originAttributesSuffix } = parsePrincipalLine(principalLine);

    // Find cache UUIDs in the remaining lines
    const uuids: string[] = [];
    let lastUpdateTime: string | undefined;
    for (let i = 2; i < block.length; i++) {
      const val = block[i].trim();
      if (UUID_REGEX.test(val)) {
        uuids.push(val);
      } else if (/^\d{13,17}$/.test(val)) {
        const num = Number(val);
        // Microseconds (16 digits) or milliseconds (13 digits)
        const ms = val.length >= 15 ? Math.floor(num / 1000) : num;
        if (ms > 946684800000 && ms < 4102444800000) {
          lastUpdateTime = new Date(ms).toISOString();
        }
      }
    }

    entries.push({
      rawLines: [...block],
      principalLine,
      origin,
      originAttributesSuffix,
      scope,
      scriptSpec,
      activeCacheName: uuids[0] ?? "",
      waitingCacheName: uuids[1] ?? "",
      lastUpdateTime
    });
  }

  for (; idx < lines.length; idx++) {
    const line = lines[idx];
    if (line.trim() === "#") {
      flushBlock(currentBlock);
      currentBlock = [];
    } else {
      currentBlock.push(line);
    }
  }
  if (currentBlock.length > 0) {
    flushBlock(currentBlock);
  }

  return { versionLine, versionNumber, entries };
}

/**
 * Serializes a ParsedServiceWorkerTxt back to Firefox's `serviceworker.txt` format.
 */
export function serializeServiceWorkerTxt(parsed: ParsedServiceWorkerTxt): string {
  const parts: string[] = [parsed.versionLine];
  for (const entry of parsed.entries) {
    parts.push(...entry.rawLines);
    parts.push("#");
  }
  return `${parts.join("\n")}\n`;
}

/**
 * Atomically removes one or more registrations (matched by scope + principalLine)
 * from `serviceworker.txt` using write-temp -> rename.
 */
export async function removeRegistrationsFromServiceWorkerTxt(
  registrarFilePath: string,
  targets: Array<{ scope: string; principalLine?: string }>
): Promise<{ removedCount: number; remainingCount: number }> {
  const content = await fs.readFile(registrarFilePath, "utf8");
  const parsed = parseServiceWorkerTxt(content);

  const before = parsed.entries.length;
  parsed.entries = parsed.entries.filter((entry) => {
    const shouldRemove = targets.some(
      (t) =>
        entry.scope === t.scope &&
        (!t.principalLine || entry.principalLine === t.principalLine)
    );
    return !shouldRemove;
  });

  const removedCount = before - parsed.entries.length;
  const serialized = serializeServiceWorkerTxt(parsed);

  const tmpPath = path.join(
    path.dirname(registrarFilePath),
    `.serviceworker.txt.tmp.${crypto.randomBytes(6).toString("hex")}`
  );
  await fs.writeFile(tmpPath, serialized, "utf8");
  await fs.rename(tmpPath, registrarFilePath);

  return { removedCount, remainingCount: parsed.entries.length };
}
