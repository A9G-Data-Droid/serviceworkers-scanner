import protobuf from "protobufjs";

const { Type, Field, Root } = protobuf;

/**
 * Programmatic protobuf schema matching Chromium's
 * components/services/storage/service_worker/service_worker_database.proto
 */
const root = new Root();

export const ServiceWorkerRegistrationDataProto = new Type("ServiceWorkerRegistrationData")
  .add(new Field("registration_id", 1, "int64"))
  .add(new Field("scope_url", 2, "string"))
  .add(new Field("script_url", 3, "string"))
  .add(new Field("version_id", 4, "int64"))
  .add(new Field("is_active", 5, "bool"))
  .add(new Field("has_fetch_handler", 6, "bool"))
  .add(new Field("last_update_check_time", 7, "int64"))
  .add(new Field("script_response_time", 8, "int64"))
  .add(new Field("resources_total_size_bytes", 10, "int64"))
  .add(new Field("update_via_cache", 13, "int32"))
  .add(new Field("script_type", 14, "int32"))
  .add(new Field("fetch_handler_type", 19, "int32"));

export const ServiceWorkerResourceRecordProto = new Type("ServiceWorkerResourceRecord")
  .add(new Field("resource_id", 1, "int64"))
  .add(new Field("url", 2, "string"))
  .add(new Field("size_bytes", 3, "int64"));

root.add(ServiceWorkerRegistrationDataProto);
root.add(ServiceWorkerResourceRecordProto);

export interface DecodedRegistrationData {
  registrationId: string;
  scopeUrl: string;
  scriptUrl: string;
  versionId: string;
  isActive: boolean;
  hasFetchHandler: boolean;
  lastUpdateCheckTime?: string;
  resourcesTotalSizeBytes?: number;
}

export interface DecodedResourceRecord {
  resourceId: string;
  url: string;
  sizeBytes: number;
}

function toStringId(val: unknown): string {
  if (val === undefined || val === null) return "0";
  if (typeof val === "object" && val !== null && "toString" in val) {
    return (val as { toString(): string }).toString();
  }
  return String(val);
}

/**
 * Converts Chromium's WebKit/Windows epoch timestamp (microseconds since 1601-01-01)
 * into an ISO-8601 string if it falls in a reasonable range.
 */
export function webkitMicrosecondsToIso(
  rawMicros: string | number | undefined
): string | undefined {
  if (!rawMicros) return undefined;
  const n = typeof rawMicros === "string" ? Number(rawMicros) : rawMicros;
  if (!Number.isFinite(n) || n <= 0) return undefined;
  // Difference between 1601-01-01 and 1970-01-01 in microseconds
  const WEBKIT_EPOCH_DIFF_US = 11644473600000000;
  const unixMs = (n - WEBKIT_EPOCH_DIFF_US) / 1000;
  if (unixMs < 946684800000 || unixMs > 4102444800000) {
    return undefined;
  }
  return new Date(unixMs).toISOString();
}

export function decodeRegistrationData(buf: Uint8Array): DecodedRegistrationData {
  const msg = ServiceWorkerRegistrationDataProto.decode(buf) as unknown as Record<string, unknown>;
  const lastUpdateRaw = toStringId(msg.last_update_check_time);
  return {
    registrationId: toStringId(msg.registration_id),
    scopeUrl: typeof msg.scope_url === "string" ? msg.scope_url : "",
    scriptUrl: typeof msg.script_url === "string" ? msg.script_url : "",
    versionId: toStringId(msg.version_id),
    isActive: Boolean(msg.is_active),
    hasFetchHandler: Boolean(msg.has_fetch_handler),
    lastUpdateCheckTime: webkitMicrosecondsToIso(lastUpdateRaw),
    resourcesTotalSizeBytes: msg.resources_total_size_bytes
      ? Number(toStringId(msg.resources_total_size_bytes))
      : undefined
  };
}

export function encodeRegistrationData(data: {
  registrationId: number | string;
  scopeUrl: string;
  scriptUrl: string;
  versionId: number | string;
  isActive?: boolean;
  hasFetchHandler?: boolean;
  lastUpdateCheckTimeMicros?: number | string;
  resourcesTotalSizeBytes?: number;
}): Buffer {
  const payload: Record<string, unknown> = {
    registration_id: Number(data.registrationId),
    scope_url: data.scopeUrl,
    script_url: data.scriptUrl,
    version_id: Number(data.versionId),
    is_active: data.isActive ?? true,
    has_fetch_handler: data.hasFetchHandler ?? true
  };
  if (data.lastUpdateCheckTimeMicros !== undefined) {
    payload.last_update_check_time = Number(data.lastUpdateCheckTimeMicros);
  }
  if (data.resourcesTotalSizeBytes !== undefined) {
    payload.resources_total_size_bytes = data.resourcesTotalSizeBytes;
  }
  const err = ServiceWorkerRegistrationDataProto.verify(payload);
  if (err) {
    throw new Error(`Invalid ServiceWorkerRegistrationData: ${err}`);
  }
  return Buffer.from(ServiceWorkerRegistrationDataProto.encode(payload).finish());
}

export function decodeResourceRecord(buf: Uint8Array): DecodedResourceRecord {
  const msg = ServiceWorkerResourceRecordProto.decode(buf) as unknown as Record<string, unknown>;
  return {
    resourceId: toStringId(msg.resource_id),
    url: typeof msg.url === "string" ? msg.url : "",
    sizeBytes: Number(toStringId(msg.size_bytes)) || 0
  };
}

export function encodeResourceRecord(data: {
  resourceId: number | string;
  url: string;
  sizeBytes: number;
}): Buffer {
  const payload = {
    resource_id: Number(data.resourceId),
    url: data.url,
    size_bytes: data.sizeBytes
  };
  const err = ServiceWorkerResourceRecordProto.verify(payload);
  if (err) {
    throw new Error(`Invalid ServiceWorkerResourceRecord: ${err}`);
  }
  return Buffer.from(ServiceWorkerResourceRecordProto.encode(payload).finish());
}
