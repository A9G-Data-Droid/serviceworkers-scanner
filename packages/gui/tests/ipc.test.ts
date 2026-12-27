import { describe, expect, it } from "vitest";
import { formatIpcError, sidecarApi } from "../src/ipc.js";

describe("GUI Tauri IPC Bridge (packages/gui)", () => {
  it("formats string, Error, structured object, and primitive IPC errors without returning undefined", () => {
    expect(formatIpcError("Sidecar failed to spawn")).toBe("Sidecar failed to spawn");
    expect(formatIpcError(new Error("Connection closed"))).toBe("Connection closed");
    expect(formatIpcError({ message: "Permission denied" })).toBe("Permission denied");
    expect(formatIpcError({ code: -32000 })).toBe('{"code":-32000}');
    expect(formatIpcError(42)).toBe("42");
  });

  it("refuses to run outside the isolated Tauri WebView host", async () => {
    await expect(sidecarApi.ping()).rejects.toThrow("Tauri IPC bridge is unavailable");
    await expect(sidecarApi.getDiagnostics()).rejects.toThrow(
      "Not running inside the Tauri desktop host"
    );
  });
});
