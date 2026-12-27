import type { Dirent } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { decompressSnappyFramedWasm } from "../../wasm/scanner-wasm.js";
import { decompressHttpBody } from "../adapter.js";

// Snappy Framed Stream identifier chunk: 0xff 0x06 0x00 0x00 "sNaPpY"
const SNAPPY_STREAM_IDENTIFIER = Buffer.from([
  0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59
]);

export function isSnappyFramedStream(buf: Buffer): boolean {
  return (
    buf.length >= SNAPPY_STREAM_IDENTIFIER.length &&
    buf.subarray(0, SNAPPY_STREAM_IDENTIFIER.length).equals(SNAPPY_STREAM_IDENTIFIER)
  );
}

/**
 * Decompresses a Snappy Framed Stream inside the zero-import pure-Rust WASM sandbox
 * (bounds-checked, capped at 32 MiB to prevent decompression bombs).
 */
export function decompressSnappyFramed(buf: Buffer): Buffer {
  if (!isSnappyFramedStream(buf)) {
    return buf;
  }
  return decompressSnappyFramedWasm(buf);
}

/**
 * Normalizes a Firefox UUID string (with or without braces) to lowercase bare UUID.
 */
export function normalizeFirefoxUuid(uuid: string): string {
  return uuid
    .trim()
    .replace(/^\{|\}$/g, "")
    .toLowerCase();
}

/**
 * Computes Firefox's morgue bucket directory number (0..255) for a body UUID:
 * Firefox hashes/uses the last byte (two hex chars) of the UUID or scans buckets.
 */
export function computeMorgueBucket(uuid: string): string {
  const clean = normalizeFirefoxUuid(uuid).replace(/-/g, "");
  if (clean.length >= 2) {
    const lastByte = Number.parseInt(clean.slice(-2), 16);
    if (!Number.isNaN(lastByte)) {
      return String(lastByte);
    }
  }
  return "0";
}

/**
 * Resolves a body UUID inside `<origin>/cache/morgue/` (checking predicted bucket first,
 * then falling back to a recursive search across all bucket subdirectories).
 */
export async function resolveMorgueFile(
  morgueDir: string,
  bodyUuid: string
): Promise<string | null> {
  const clean = normalizeFirefoxUuid(bodyUuid);
  const candidates = [`{${clean}}.final`, `${clean}.final`];
  const bucket = computeMorgueBucket(clean);

  // Fast path: direct predicted bucket lookup
  for (const fileName of candidates) {
    const direct = path.join(morgueDir, bucket, fileName);
    try {
      await fs.access(direct);
      return direct;
    } catch {
      // keep checking
    }
  }

  // Fallback: scan all subdirectories of morgue/
  let buckets: Dirent[];
  try {
    buckets = await fs.readdir(morgueDir, { withFileTypes: true });
  } catch {
    return null;
  }

  for (const entry of buckets) {
    if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      if (candidates.includes(lower)) {
        return path.join(morgueDir, entry.name);
      }
      continue;
    }
    if (!entry.isDirectory()) continue;
    for (const fileName of candidates) {
      const candidatePath = path.join(morgueDir, entry.name, fileName);
      try {
        await fs.access(candidatePath);
        return candidatePath;
      } catch {
        // continue
      }
    }
  }

  return null;
}

/**
 * Reads a Firefox morgue `.final` body file, decompresses its Snappy Framed Stream,
 * and applies any HTTP Content-Encoding decompression (gzip/br/deflate).
 */
export async function readMorgueBody(
  morgueFilePath: string,
  contentEncoding?: string
): Promise<Buffer> {
  const raw = await fs.readFile(morgueFilePath);
  const unframed = decompressSnappyFramed(raw);
  return decompressHttpBody(unframed, contentEncoding);
}
