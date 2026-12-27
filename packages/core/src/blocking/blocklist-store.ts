import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import type { BlocklistRecord } from "../types/index.js";
import { getDefaultBlocklistPath } from "../platform/paths.js";

interface BlocklistFileSchema {
  version: 1;
  updatedAt: string;
  records: BlocklistRecord[];
}

export async function readBlocklist(
  blocklistPath?: string
): Promise<BlocklistRecord[]> {
  const target = getDefaultBlocklistPath(blocklistPath);
  try {
    const raw = await fs.readFile(target, "utf8");
    const parsed = JSON.parse(raw) as BlocklistFileSchema;
    if (Array.isArray(parsed?.records)) {
      return parsed.records;
    }
    return [];
  } catch {
    return [];
  }
}

export async function writeBlocklist(
  records: BlocklistRecord[],
  blocklistPath?: string
): Promise<void> {
  const target = getDefaultBlocklistPath(blocklistPath);
  const dir = path.dirname(target);
  await fs.mkdir(dir, { recursive: true });

  const payload: BlocklistFileSchema = {
    version: 1,
    updatedAt: new Date().toISOString(),
    records
  };

  const tmp = path.join(
    dir,
    `.blocklist.json.tmp.${crypto.randomBytes(6).toString("hex")}`
  );
  await fs.writeFile(tmp, JSON.stringify(payload, null, 2), "utf8");
  await fs.rename(tmp, target);
}

export function normalizeOriginForBlocklist(originOrUrl: string): string {
  try {
    return new URL(originOrUrl).origin.toLowerCase();
  } catch {
    return originOrUrl.trim().replace(/\/+$/, "").toLowerCase();
  }
}
