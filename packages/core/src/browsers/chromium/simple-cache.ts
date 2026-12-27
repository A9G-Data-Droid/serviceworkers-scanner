import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { crc32, decompressHttpBody } from "../adapter.js";
import { parseSimpleCacheWasm } from "../../wasm/scanner-wasm.js";

// Chromium net/disk_cache/simple/simple_entry_format.h constants
export const SIMPLE_INITIAL_MAGIC_NUMBER = 0xfcfb6d1ba7725c30n;
export const SIMPLE_FINAL_MAGIC_NUMBER = 0xf4fa6f45970d41d8n;
export const SIMPLE_FILE_HEADER_SIZE = 24;
export const SIMPLE_FILE_EOF_SIZE = 24;

export const SIMPLE_EOF_FLAG_HAS_CRC32 = 1 << 0;
export const SIMPLE_EOF_FLAG_HAS_KEY_SHA256 = 1 << 1;

export interface SimpleCacheEntry {
  filePath: string;
  key: string;
  httpHeadersRaw?: string;
  contentType?: string;
  contentEncoding?: string;
  rawStream1Bytes: number;
  crcValid?: boolean;
  body: Buffer;
  bodyUtf8: string;
}

/**
 * Computes Chromium's Simple Cache entry hash filename prefix:
 * first 8 bytes of SHA-1(key) interpreted as little-endian uint64, formatted as 16 lowercase hex chars.
 * For ServiceWorker ScriptCache, Chromium uses the decimal resource_id string as the cache key.
 */
export function computeSimpleCacheEntryHash(key: string): string {
  const sha1 = crypto.createHash("sha1").update(key, "utf8").digest();
  const hashVal = sha1.readBigUInt64LE(0);
  return hashVal.toString(16).padStart(16, "0");
}

/**
 * Parses HTTP response headers embedded in Stream 0 (Chromium HttpResponseInfo Pickle).
 * Chromium stores null-separated header lines starting with "HTTP/1.1 200 OK\0Header: Value\0...".
 */
function parseStream0Headers(stream0: Buffer): {
  raw?: string;
  contentType?: string;
  contentEncoding?: string;
} {
  if (stream0.length === 0) return {};

  // Locate "HTTP/" marker inside the Pickle payload
  const httpIdx = stream0.indexOf(Buffer.from("HTTP/"));
  if (httpIdx === -1) return {};

  const slice = stream0.subarray(httpIdx);
  // Headers are null-terminated strings ending at double null (\0\0)
  const doubleNull = slice.indexOf(Buffer.from([0x00, 0x00]));
  const headerBuf = doubleNull !== -1 ? slice.subarray(0, doubleNull) : slice;
  const lines = headerBuf
    .toString("latin1")
    .split("\0")
    .map((l) => l.trim())
    .filter(Boolean);

  let contentType: string | undefined;
  let contentEncoding: string | undefined;
  for (const line of lines) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (name === "content-type") contentType = val;
    if (name === "content-encoding") contentEncoding = val;
  }

  return {
    raw: lines.join("\n"),
    contentType,
    contentEncoding
  };
}

/**
 * Parses a Chromium Simple Cache `_0` file containing Stream 1 (body) and Stream 0 (HTTP metadata).
 * Layout of `<hash>_0`:
 *   [SimpleFileHeader (24 bytes)]
 *   [Key bytes (key_length)]
 *   [Stream 1 data (script body)]
 *   [SimpleFileEOF for Stream 1 (24 bytes)]
 *   [Stream 0 data (HttpResponseInfo pickle)]
 *   [optional 32-byte key SHA-256 if FLAG_HAS_KEY_SHA256 is set in Stream 0 EOF]
 *   [SimpleFileEOF for Stream 0 (24 bytes)]
 */
export function parseSimpleCacheFile(buf: Buffer, filePath = ""): SimpleCacheEntry | null {
  const parsed = parseSimpleCacheWasm(buf);
  if (!parsed.ok) {
    return null;
  }

  const stream1Buf = buf.subarray(
    parsed.stream1Offset,
    parsed.stream1Offset + parsed.stream1Length
  );
  const decompressed = decompressHttpBody(stream1Buf, parsed.contentEncoding);
  return {
    filePath,
    key: parsed.key,
    httpHeadersRaw: parsed.httpHeadersRaw,
    contentType: parsed.contentType,
    contentEncoding: parsed.contentEncoding,
    rawStream1Bytes: parsed.stream1Length,
    crcValid: parsed.crcValid,
    body: decompressed,
    bodyUtf8: decompressed.toString("utf8")
  };
}

/**
 * Encodes a valid Chromium Simple Cache `_0` binary file (used for binary fixture tests).
 * Matches real Chromium simple_entry_format.h where eof1.stream_size is always 0.
 */
export function encodeSimpleCacheFile(params: {
  key: string;
  body: Buffer;
  contentType?: string;
  contentEncoding?: string;
  includeKeySha256?: boolean;
}): Buffer {
  const keyBuf = Buffer.from(params.key, "utf8");
  const header = Buffer.alloc(SIMPLE_FILE_HEADER_SIZE);
  header.writeBigUInt64LE(SIMPLE_INITIAL_MAGIC_NUMBER, 0);
  header.writeUInt32LE(5, 8); // SimpleCache version 5
  header.writeUInt32LE(keyBuf.length, 12);
  header.writeUInt32LE(crc32(keyBuf), 16);
  header.writeUInt32LE(0, 20);

  // Stream 1 EOF — real Chromium leaves stream_size = 0 for stream 1!
  const eof1 = Buffer.alloc(SIMPLE_FILE_EOF_SIZE);
  eof1.writeBigUInt64LE(SIMPLE_FINAL_MAGIC_NUMBER, 0);
  eof1.writeUInt32LE(SIMPLE_EOF_FLAG_HAS_CRC32, 8);
  eof1.writeUInt32LE(crc32(params.body), 12);
  eof1.writeUInt32LE(0, 16);
  eof1.writeUInt32LE(0, 20);

  // Stream 0: synthetic HttpResponseInfo pickle with null-delimited HTTP headers
  const headerLines = [
    "HTTP/1.1 200 OK",
    `Content-Type: ${params.contentType ?? "application/javascript; charset=utf-8"}`
  ];
  if (params.contentEncoding) {
    headerLines.push(`Content-Encoding: ${params.contentEncoding}`);
  }
  const headersStr = `${headerLines.join("\0")}\0\0`;
  const picklePrefix = Buffer.alloc(16);
  const headersBuf = Buffer.from(headersStr, "latin1");
  const stream0 = Buffer.concat([picklePrefix, headersBuf]);

  const includeSha = params.includeKeySha256 ?? true;
  const keySha256 = includeSha
    ? crypto.createHash("sha256").update(keyBuf).digest()
    : Buffer.alloc(0);

  const eof0 = Buffer.alloc(SIMPLE_FILE_EOF_SIZE);
  eof0.writeBigUInt64LE(SIMPLE_FINAL_MAGIC_NUMBER, 0);
  eof0.writeUInt32LE(
    SIMPLE_EOF_FLAG_HAS_CRC32 | (includeSha ? SIMPLE_EOF_FLAG_HAS_KEY_SHA256 : 0),
    8
  );
  eof0.writeUInt32LE(crc32(stream0), 12);
  eof0.writeUInt32LE(stream0.length, 16);
  eof0.writeUInt32LE(0, 20);

  return Buffer.concat([header, keyBuf, params.body, eof1, stream0, keySha256, eof0]);
}

/**
 * Scans a Chromium ScriptCache directory and indexes all Simple Cache entries by their key.
 */
export async function readSimpleCacheDirectory(
  scriptCacheDir: string
): Promise<Map<string, SimpleCacheEntry>> {
  const map = new Map<string, SimpleCacheEntry>();
  let entries;
  try {
    entries = await fs.readdir(scriptCacheDir, { withFileTypes: true });
  } catch {
    return map;
  }

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    // Simple Cache stream 0/1 files end with _0
    if (!entry.name.endsWith("_0")) continue;
    const fullPath = path.join(scriptCacheDir, entry.name);
    try {
      const buf = await fs.readFile(fullPath);
      const parsed = parseSimpleCacheFile(buf, fullPath);
      if (parsed) {
        map.set(parsed.key, parsed);
      }
    } catch {
      // Skip unreadable or truncated entry
    }
  }
  return map;
}

/**
 * Finds Simple Cache files on disk matching a given resource key (resource_id or URL).
 */
export async function findSimpleCacheFilesForKeys(
  scriptCacheDir: string,
  keys: string[]
): Promise<string[]> {
  const targetHashes = new Set(keys.map((k) => computeSimpleCacheEntryHash(k)));
  const targetKeys = new Set(keys);
  const matchedFiles: string[] = [];

  let entries;
  try {
    entries = await fs.readdir(scriptCacheDir, { withFileTypes: true });
  } catch {
    return matchedFiles;
  }

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const fullPath = path.join(scriptCacheDir, entry.name);
    const prefix = entry.name.split("_")[0];
    if (targetHashes.has(prefix)) {
      matchedFiles.push(fullPath);
      continue;
    }
    // Also check parsed key in case a custom hash collision suffix was used
    if (entry.name.endsWith("_0")) {
      try {
        const buf = await fs.readFile(fullPath);
        const parsed = parseSimpleCacheFile(buf, fullPath);
        if (parsed && targetKeys.has(parsed.key)) {
          matchedFiles.push(fullPath);
        }
      } catch {
        // Ignore
      }
    }
  }
  return matchedFiles;
}
