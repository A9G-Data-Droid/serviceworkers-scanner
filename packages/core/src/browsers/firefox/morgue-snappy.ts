import fs from "node:fs/promises";
import path from "node:path";
import snappyjs from "snappyjs";
import { crc32c, decompressHttpBody, maskSnappyCrc32c } from "../adapter.js";
import { decompressSnappyFramedWasm } from "../../wasm/scanner-wasm.js";

// Snappy Framed Stream identifier chunk: 0xff 0x06 0x00 0x00 "sNaPpY"
const SNAPPY_STREAM_IDENTIFIER = Buffer.from([
  0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59
]);

const CHUNK_COMPRESSED = 0x00;
const CHUNK_UNCOMPRESSED = 0x01;
const CHUNK_PADDING = 0xfe;
const CHUNK_STREAM_IDENTIFIER = 0xff;
const MAX_UNCOMPRESSED_CHUNK_SIZE = 65536;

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
 * Encodes raw bytes into a valid Snappy Framed Stream (used for Firefox binary fixture tests).
 */
export function encodeSnappyFramed(raw: Buffer): Buffer {
  const parts: Buffer[] = [SNAPPY_STREAM_IDENTIFIER];
  let offset = 0;

  while (offset < raw.length || offset === 0) {
    const slice = raw.subarray(
      offset,
      Math.min(offset + MAX_UNCOMPRESSED_CHUNK_SIZE, raw.length)
    );
    offset += slice.length;

    const checksum = maskSnappyCrc32c(crc32c(slice));
    const compressed = Buffer.from(snappyjs.compress(slice));

    const header = Buffer.alloc(8);
    if (compressed.length < slice.length) {
      const len = compressed.length + 4;
      header[0] = CHUNK_COMPRESSED;
      header[1] = len & 0xff;
      header[2] = (len >>> 8) & 0xff;
      header[3] = (len >>> 16) & 0xff;
      header.writeUInt32LE(checksum, 4);
      parts.push(header, compressed);
    } else {
      const len = slice.length + 4;
      header[0] = CHUNK_UNCOMPRESSED;
      header[1] = len & 0xff;
      header[2] = (len >>> 8) & 0xff;
      header[3] = (len >>> 16) & 0xff;
      header.writeUInt32LE(checksum, 4);
      parts.push(header, slice);
    }

    if (offset >= raw.length) break;
  }

  return Buffer.concat(parts);
}

/**
 * Normalizes a Firefox UUID string (with or without braces) to lowercase bare UUID.
 */
export function normalizeFirefoxUuid(uuid: string): string {
  return uuid.trim().replace(/^\{|\}$/g, "").toLowerCase();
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
  let buckets;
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
