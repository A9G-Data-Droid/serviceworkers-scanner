import fs from "node:fs/promises";
import path from "node:path";
import { ClassicLevel } from "classic-level";
import {
  type DecodedRegistrationData,
  type DecodedResourceRecord,
  decodeRegistrationData,
  decodeResourceRecord
} from "./proto.js";

export interface RawLevelDbRegistration {
  keyHex: string;
  keyString: string;
  originKey: string;
  data: DecodedRegistrationData;
  resources: DecodedResourceRecord[];
}

const REG_PREFIX = Buffer.from("REG:");
const RES_PREFIX = Buffer.from("RES:");

function parseOriginFromRegKey(keyBuf: Buffer): string {
  // Chromium REG key format: "REG:" + <origin_or_storage_key> + "\x00" + <registration_id>
  const body = keyBuf.subarray(REG_PREFIX.length);
  const sepIdx = body.indexOf(0x00);
  if (sepIdx !== -1) {
    return body.subarray(0, sepIdx).toString("utf8");
  }
  // Fallback: split on last ':' if null separator is absent in custom/legacy keys
  const str = body.toString("utf8");
  const lastColon = str.lastIndexOf(":");
  return lastColon > 0 ? str.slice(0, lastColon) : str;
}

function parseVersionIdFromResKey(keyBuf: Buffer): string | null {
  // Chromium RES key format: "RES:" + <version_id> + "\x00" + <resource_id>
  const body = keyBuf.subarray(RES_PREFIX.length);
  const sepIdx = body.indexOf(0x00);
  if (sepIdx !== -1) {
    return body.subarray(0, sepIdx).toString("utf8");
  }
  const str = body.toString("utf8");
  const firstColon = str.indexOf(":");
  return firstColon > 0 ? str.slice(0, firstColon) : null;
}

/**
 * Reads all Service Worker registrations (REG:) and resource records (RES:)
 * from a snapshotted Chromium Service Worker LevelDB directory.
 */
export async function readServiceWorkerLevelDb(
  levelDbDir: string
): Promise<{ registrations: RawLevelDbRegistration[]; warnings: string[] }> {
  const warnings: string[] = [];
  const registrationsByKey = new Map<string, RawLevelDbRegistration>();
  const resourcesByVersion = new Map<string, DecodedResourceRecord[]>();

  let db: ClassicLevel<Buffer, Buffer> | null = null;
  try {
    db = new ClassicLevel<Buffer, Buffer>(levelDbDir, {
      keyEncoding: "buffer",
      valueEncoding: "buffer",
      createIfMissing: false
    });
    await db.open();

    for await (const [keyBuf, valueBuf] of db.iterator()) {
      if (keyBuf.subarray(0, REG_PREFIX.length).equals(REG_PREFIX)) {
        try {
          const decoded = decodeRegistrationData(valueBuf);
          const keyHex = keyBuf.toString("hex");
          registrationsByKey.set(keyHex, {
            keyHex,
            keyString: keyBuf.toString("utf8"),
            originKey: parseOriginFromRegKey(keyBuf),
            data: decoded,
            resources: []
          });
        } catch (err) {
          warnings.push(
            `Failed to decode REG protobuf (${keyBuf.toString("utf8")}): ${(err as Error).message}`
          );
        }
      } else if (keyBuf.subarray(0, RES_PREFIX.length).equals(RES_PREFIX)) {
        const versionId = parseVersionIdFromResKey(keyBuf);
        if (!versionId) continue;
        try {
          const decoded = decodeResourceRecord(valueBuf);
          const list = resourcesByVersion.get(versionId) ?? [];
          list.push(decoded);
          resourcesByVersion.set(versionId, list);
        } catch (err) {
          warnings.push(
            `Failed to decode RES protobuf (${keyBuf.toString("utf8")}): ${(err as Error).message}`
          );
        }
      }
    }
  } catch (err) {
    warnings.push(
      `classic-level open failed (${(err as Error).message}); attempting raw log/ldb fallback scan`
    );
    const fallback = await fallbackScanLevelDbFiles(levelDbDir);
    for (const r of fallback.registrations) {
      registrationsByKey.set(r.keyHex, r);
    }
    warnings.push(...fallback.warnings);
  } finally {
    if (db) {
      await db.close().catch(() => {});
    }
  }

  for (const reg of registrationsByKey.values()) {
    const resList = resourcesByVersion.get(reg.data.versionId);
    if (resList && resList.length > 0) {
      reg.resources = resList;
    }
  }

  return {
    registrations: Array.from(registrationsByKey.values()),
    warnings
  };
}

/**
 * Pure-JS read-only fallback that scans raw .log / .ldb files for REG: and RES:
 * entries if LevelDB metadata is partially damaged or mid-compaction.
 */
async function fallbackScanLevelDbFiles(
  levelDbDir: string
): Promise<{ registrations: RawLevelDbRegistration[]; warnings: string[] }> {
  const warnings: string[] = [];
  const registrations: RawLevelDbRegistration[] = [];

  let files: string[];
  try {
    files = await fs.readdir(levelDbDir);
  } catch {
    return { registrations, warnings };
  }

  const targetFiles = files.filter(
    (f) => f.endsWith(".log") || f.endsWith(".ldb") || f.endsWith(".sst")
  );
  const seenKeys = new Set<string>();

  for (const file of targetFiles) {
    let buf: Buffer;
    try {
      buf = await fs.readFile(path.join(levelDbDir, file));
    } catch {
      continue;
    }

    let offset = 0;
    while (offset < buf.length) {
      const idx = buf.indexOf(REG_PREFIX, offset);
      if (idx === -1) break;
      // Search for a plausible null-terminated REG key followed by varint length + protobuf
      const nulIdx = buf.indexOf(0x00, idx + REG_PREFIX.length);
      if (nulIdx !== -1 && nulIdx - idx < 512) {
        // Read ASCII digits for registration id after null byte
        let endKey = nulIdx + 1;
        while (endKey < buf.length && buf[endKey] >= 0x30 && buf[endKey] <= 0x39) {
          endKey++;
        }
        const keyBuf = buf.subarray(idx, endKey);
        const keyHex = keyBuf.toString("hex");
        if (!seenKeys.has(keyHex) && endKey < buf.length - 4) {
          // Try reading varint value length right after key (LevelDB write-batch format)
          const { value: valLen, bytesRead } = readVarint(buf, endKey);
          if (valLen > 4 && valLen < 65536 && endKey + bytesRead + valLen <= buf.length) {
            const valSlice = buf.subarray(endKey + bytesRead, endKey + bytesRead + valLen);
            try {
              const decoded = decodeRegistrationData(valSlice);
              if (decoded.scopeUrl.startsWith("http")) {
                seenKeys.add(keyHex);
                registrations.push({
                  keyHex,
                  keyString: keyBuf.toString("utf8"),
                  originKey: parseOriginFromRegKey(keyBuf),
                  data: decoded,
                  resources: []
                });
              }
            } catch {
              // Not a valid protobuf record at this offset
            }
          }
        }
      }
      offset = idx + REG_PREFIX.length;
    }
  }

  return { registrations, warnings };
}

function readVarint(buf: Buffer, offset: number): { value: number; bytesRead: number } {
  let result = 0;
  let shift = 0;
  let bytesRead = 0;
  while (offset + bytesRead < buf.length && bytesRead < 5) {
    const byte = buf[offset + bytesRead];
    result |= (byte & 0x7f) << shift;
    bytesRead++;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result >>> 0, bytesRead };
}

/**
 * Surgically deletes a single Service Worker registration and its associated
 * REG:, REGID_TO_ORIGIN:, REGID_TO_STORAGE_KEY:, RES:, and REG_USER_DATA: keys
 * from a Chromium Service Worker LevelDB without disturbing sibling registrations.
 */
export async function deleteRegistrationFromLevelDb(
  levelDbDir: string,
  target: {
    registrationKeyHex: string;
    registrationId: string;
    versionId: string;
    originKey: string;
  }
): Promise<{ deletedKeyCount: number }> {
  const db = new ClassicLevel<Buffer, Buffer>(levelDbDir, {
    keyEncoding: "buffer",
    valueEncoding: "buffer",
    createIfMissing: false
  });
  await db.open();

  try {
    const keysToDelete: Buffer[] = [];
    const exactRegKey = Buffer.from(target.registrationKeyHex, "hex");
    const regIdToOriginPrefix = Buffer.from(`REGID_TO_ORIGIN:${target.registrationId}`);
    const regIdToStorageKeyPrefix = Buffer.from(`REGID_TO_STORAGE_KEY:${target.registrationId}`);
    const resVersionPrefixNull = Buffer.from(`RES:${target.versionId}\x00`);
    const resVersionPrefixColon = Buffer.from(`RES:${target.versionId}:`);
    const regUserDataPrefixNull = Buffer.from(`REG_USER_DATA:${target.registrationId}\x00`);
    const regUserDataPrefixColon = Buffer.from(`REG_USER_DATA:${target.registrationId}:`);
    const regHasUserDataPrefix = Buffer.from(`REG_HAS_USER_DATA:`);

    for await (const [keyBuf] of db.iterator({ values: false })) {
      if (
        keyBuf.equals(exactRegKey) ||
        keyBuf.equals(regIdToOriginPrefix) ||
        keyBuf.equals(regIdToStorageKeyPrefix) ||
        keyBuf.subarray(0, resVersionPrefixNull.length).equals(resVersionPrefixNull) ||
        keyBuf.subarray(0, resVersionPrefixColon.length).equals(resVersionPrefixColon) ||
        keyBuf.subarray(0, regUserDataPrefixNull.length).equals(regUserDataPrefixNull) ||
        keyBuf.subarray(0, regUserDataPrefixColon.length).equals(regUserDataPrefixColon)
      ) {
        keysToDelete.push(Buffer.from(keyBuf));
      } else if (
        keyBuf.subarray(0, regHasUserDataPrefix.length).equals(regHasUserDataPrefix) &&
        keyBuf.toString("utf8").endsWith(`\x00${target.registrationId}`)
      ) {
        keysToDelete.push(Buffer.from(keyBuf));
      }
    }

    if (keysToDelete.length > 0) {
      const batch = db.batch();
      for (const k of keysToDelete) {
        batch.del(k);
      }
      await batch.write();
    }

    return { deletedKeyCount: keysToDelete.length };
  } finally {
    await db.close();
  }
}
