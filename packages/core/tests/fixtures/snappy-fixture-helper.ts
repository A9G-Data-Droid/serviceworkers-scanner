import snappyjs from "snappyjs";
import { crc32c, maskSnappyCrc32c } from "../../src/index.js";

const SNAPPY_STREAM_IDENTIFIER = Buffer.from([
  0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59
]);
const CHUNK_COMPRESSED = 0x00;
const CHUNK_UNCOMPRESSED = 0x01;
const MAX_UNCOMPRESSED_CHUNK_SIZE = 65536;

/**
 * Encodes raw bytes into a valid Snappy Framed Stream for Firefox binary fixture tests.
 */
export function encodeSnappyFramed(raw: Buffer): Buffer {
  const parts: Buffer[] = [SNAPPY_STREAM_IDENTIFIER];
  let offset = 0;

  while (offset < raw.length || offset === 0) {
    const slice = raw.subarray(offset, Math.min(offset + MAX_UNCOMPRESSED_CHUNK_SIZE, raw.length));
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
