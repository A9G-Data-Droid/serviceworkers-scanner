import fs from "node:fs/promises";
import path from "node:path";
import { decompressHttpBody } from "../adapter.js";

// Legacy Chromium Blockfile Cache magic numbers (net/disk_cache/blockfile/disk_format.h)
export const BLOCKFILE_INDEX_MAGIC = 0xc103cac3;
export const BLOCKFILE_DATA_MAGIC = 0xc104cac3;

const BLOCK_FILE_HEADER_SIZE = 8192;
const ENTRY_STORE_SIZE = 256;

export interface BlockfileCacheEntry {
  key: string;
  contentType?: string;
  contentEncoding?: string;
  rawStream1Bytes: number;
  body: Buffer;
  bodyUtf8: string;
}

interface CacheAddr {
  initialized: boolean;
  isSeparateFile: boolean;
  fileNumber: number;
  fileType: number;
  numBlocks: number;
  startBlock: number;
}

function decodeCacheAddr(addr: number): CacheAddr {
  const initialized = (addr & 0x80000000) !== 0;
  const fileType = (addr >>> 28) & 0x7;
  const isSeparateFile = fileType === 0;
  if (isSeparateFile) {
    return {
      initialized,
      isSeparateFile: true,
      fileNumber: addr & 0x0fffffff,
      fileType,
      numBlocks: 0,
      startBlock: 0
    };
  }
  const numBlocks = ((addr >>> 24) & 0x3) + 1;
  const fileNumber = (addr >>> 16) & 0xff;
  const startBlock = addr & 0xffff;
  return {
    initialized,
    isSeparateFile: false,
    fileNumber,
    fileType,
    numBlocks,
    startBlock
  };
}

function blockSizeForFileType(fileType: number): number {
  switch (fileType) {
    case 1:
      return 36; // Rankings
    case 2:
      return 256; // Block 256
    case 3:
      return 1024; // Block 1K
    case 4:
      return 4096; // Block 4K
    default:
      return 0;
  }
}

async function readBlockData(
  cacheDir: string,
  dataFiles: Map<number, Buffer>,
  addrRaw: number,
  size: number
): Promise<Buffer | null> {
  if (size <= 0) return Buffer.alloc(0);
  const addr = decodeCacheAddr(addrRaw);
  if (!addr.initialized) return null;

  if (addr.isSeparateFile) {
    const fileName = `f_${addr.fileNumber.toString(16).padStart(6, "0")}`;
    try {
      const buf = await fs.readFile(path.join(cacheDir, fileName));
      return buf.subarray(0, Math.min(size, buf.length));
    } catch {
      return null;
    }
  }

  const blockSize = blockSizeForFileType(addr.fileType);
  if (blockSize === 0) return null;

  const fileBuf = dataFiles.get(addr.fileNumber);
  if (!fileBuf) return null;

  const offset = BLOCK_FILE_HEADER_SIZE + addr.startBlock * blockSize;
  const end = offset + size;
  if (offset < BLOCK_FILE_HEADER_SIZE || end > fileBuf.length) {
    return null;
  }
  return fileBuf.subarray(offset, end);
}

function parseHeadersFromBuffer(buf: Buffer): {
  contentType?: string;
  contentEncoding?: string;
} {
  const idx = buf.indexOf(Buffer.from("HTTP/"));
  if (idx === -1) return {};
  const slice = buf.subarray(idx);
  const doubleNull = slice.indexOf(Buffer.from([0x00, 0x00]));
  const headerStr = (doubleNull !== -1 ? slice.subarray(0, doubleNull) : slice).toString("latin1");
  let contentType: string | undefined;
  let contentEncoding: string | undefined;
  for (const line of headerStr.split("\0")) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (name === "content-type") contentType = val;
    if (name === "content-encoding") contentEncoding = val;
  }
  return { contentType, contentEncoding };
}

/**
 * Checks whether a directory contains a Chromium Blockfile Cache (`index` with 0xc103cac3 magic).
 */
export async function isBlockfileCacheDirectory(cacheDir: string): Promise<boolean> {
  try {
    const indexBuf = await fs.readFile(path.join(cacheDir, "index"));
    if (indexBuf.length < 16) return false;
    return indexBuf.readUInt32LE(0) === BLOCKFILE_INDEX_MAGIC;
  } catch {
    return false;
  }
}

/**
 * Reads entries from a legacy Chromium Blockfile Cache (`index`, `data_0`..`data_3`, `f_xxxxxx`).
 */
export async function readBlockfileCacheDirectory(
  cacheDir: string
): Promise<Map<string, BlockfileCacheEntry>> {
  const result = new Map<string, BlockfileCacheEntry>();
  if (!(await isBlockfileCacheDirectory(cacheDir))) {
    return result;
  }

  let indexBuf: Buffer;
  try {
    indexBuf = await fs.readFile(path.join(cacheDir, "index"));
  } catch {
    return result;
  }

  // Load data_0..data_3 files into memory
  const dataFiles = new Map<number, Buffer>();
  for (let i = 0; i < 8; i++) {
    try {
      const buf = await fs.readFile(path.join(cacheDir, `data_${i}`));
      if (buf.length >= BLOCK_FILE_HEADER_SIZE && buf.readUInt32LE(0) === BLOCKFILE_DATA_MAGIC) {
        dataFiles.set(i, buf);
      }
    } catch {
      // data_i absent
    }
  }

  // IndexHeader is 368 bytes; followed by hash table of uint32 CacheAddr entries
  const INDEX_HEADER_SIZE = 368;
  const tableLen =
    indexBuf.readUInt32LE(28) || Math.floor((indexBuf.length - INDEX_HEADER_SIZE) / 4);
  const visitedAddrs = new Set<number>();

  for (let i = 0; i < tableLen; i++) {
    const off = INDEX_HEADER_SIZE + i * 4;
    if (off + 4 > indexBuf.length) break;
    let entryAddr = indexBuf.readUInt32LE(off);

    while (entryAddr !== 0 && !visitedAddrs.has(entryAddr)) {
      visitedAddrs.add(entryAddr);
      const entryBuf = await readBlockData(cacheDir, dataFiles, entryAddr, ENTRY_STORE_SIZE);
      if (!entryBuf || entryBuf.length < ENTRY_STORE_SIZE) break;

      const nextAddr = entryBuf.readUInt32LE(4);
      const keyLen = entryBuf.readInt32LE(32);
      const longKeyAddr = entryBuf.readUInt32LE(36);
      const dataSize0 = entryBuf.readInt32LE(40);
      const dataSize1 = entryBuf.readInt32LE(44);
      const dataAddr0 = entryBuf.readUInt32LE(56);
      const dataAddr1 = entryBuf.readUInt32LE(60);

      let key = "";
      if (keyLen > 0 && keyLen <= 160 && longKeyAddr === 0) {
        key = entryBuf.subarray(96, 96 + keyLen).toString("utf8");
      } else if (keyLen > 0 && longKeyAddr !== 0) {
        const longKeyBuf = await readBlockData(cacheDir, dataFiles, longKeyAddr, keyLen);
        if (longKeyBuf) key = longKeyBuf.toString("utf8");
      }

      if (key && dataSize1 > 0) {
        const stream0Buf =
          dataSize0 > 0 ? await readBlockData(cacheDir, dataFiles, dataAddr0, dataSize0) : null;
        const stream1Buf = await readBlockData(cacheDir, dataFiles, dataAddr1, dataSize1);
        if (stream1Buf) {
          const headers = stream0Buf ? parseHeadersFromBuffer(stream0Buf) : {};
          const body = decompressHttpBody(stream1Buf, headers.contentEncoding);
          result.set(key, {
            key,
            contentType: headers.contentType,
            contentEncoding: headers.contentEncoding,
            rawStream1Bytes: stream1Buf.length,
            body,
            bodyUtf8: body.toString("utf8")
          });
        }
      }

      entryAddr = nextAddr;
    }
  }

  return result;
}
