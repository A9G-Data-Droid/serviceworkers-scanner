import crypto from "node:crypto";
import zlib from "node:zlib";
import type {
  DiscoveredProfile,
  ServiceWorkerRegistration
} from "../types/index.js";

export interface BrowserAdapter {
  readonly engine: "chromium" | "gecko";
  discoverProfiles(
    userDataDir: string,
    browserId: string,
    browserName: string,
    channel: DiscoveredProfile["channel"],
    singleProfileRoot?: boolean
  ): Promise<DiscoveredProfile[]>;
  extractRegistrations(profile: DiscoveredProfile): Promise<{
    registrations: ServiceWorkerRegistration[];
    errors: string[];
  }>;
}

export function extractOrigin(urlStr: string): string {
  try {
    const u = new URL(urlStr);
    return u.origin;
  } catch {
    return urlStr;
  }
}

export function computeSha256(data: string | Buffer): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function makeWorkerId(
  browserId: string,
  profileDir: string,
  uniqueKey: string
): string {
  return crypto
    .createHash("sha256")
    .update(`${browserId}|${profileDir}|${uniqueKey}`)
    .digest("hex")
    .slice(0, 16);
}

/**
 * Decompresses an HTTP response body according to Content-Encoding (gzip, br, deflate)
 * or magic bytes if Content-Encoding was omitted.
 */
export function decompressHttpBody(
  raw: Buffer,
  contentEncoding?: string
): Buffer {
  if (raw.length === 0) return raw;
  const enc = (contentEncoding ?? "").toLowerCase().trim();

  try {
    if (enc.includes("gzip") || enc.includes("x-gzip")) {
      return zlib.gunzipSync(raw);
    }
    if (enc.includes("br")) {
      return zlib.brotliDecompressSync(raw);
    }
    if (enc.includes("deflate")) {
      try {
        return zlib.inflateSync(raw);
      } catch {
        return zlib.inflateRawSync(raw);
      }
    }
    // Auto-detect gzip magic bytes 1f 8b if header wasn't parsed
    if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
      return zlib.gunzipSync(raw);
    }
  } catch {
    // Fall back to raw bytes if decompression fails
  }
  return raw;
}

// Standard IEEE 802.3 CRC-32 table (used by Chromium Simple Cache)
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// Castagnoli CRC-32C table (used by Snappy Framed Streams)
const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0x82f63b78 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32c(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32C_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function maskSnappyCrc32c(crc: number): number {
  return (((crc >>> 15) | (crc << 17)) + 0xa282ead8) >>> 0;
}
