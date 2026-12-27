import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  extractExtensionIdFromUrl,
  loadChromiumExtensionMap,
  loadFirefoxExtensionMap,
  matchBrowserProcesses,
  parseServiceWorkerTxt,
  parseWindowsProcessJson,
  resolveBrowserRoots
} from "../src/index.js";

const tempDirs: string[] = [];
afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true }).catch(() => {});
  }
});

describe("Cross-Platform Registry & Process Detection (Linux & Windows)", () => {
  it("resolves Linux native, Flatpak, and Snap roots across Chromium and Gecko families", () => {
    const roots = resolveBrowserRoots({
      platform: "linux",
      homeDir: "/home/alice"
    });

    const ids = new Set(roots.map((r) => r.browser.id));
    expect(ids.has("chrome")).toBe(true);
    expect(ids.has("brave")).toBe(true);
    expect(ids.has("edge")).toBe(true);
    expect(ids.has("vivaldi")).toBe(true);
    expect(ids.has("opera")).toBe(true);
    expect(ids.has("firefox")).toBe(true);
    expect(ids.has("librewolf")).toBe(true);
    expect(ids.has("waterfox")).toBe(true);
    expect(ids.has("zen")).toBe(true);

    expect(
      roots.some(
        (r) =>
          r.browser.id === "firefox" &&
          r.channel === "snap" &&
          r.userDataDir === "/home/alice/snap/firefox/common/.mozilla/firefox"
      )
    ).toBe(true);
    expect(
      roots.some(
        (r) =>
          r.browser.id === "brave" &&
          r.channel === "flatpak" &&
          r.userDataDir.includes(".var/app/com.brave.Browser")
      )
    ).toBe(true);
  });

  it("resolves Windows LOCALAPPDATA and APPDATA paths including Opera GX and Zen Browser", () => {
    const roots = resolveBrowserRoots({
      platform: "win32",
      homeDir: "C:\\Users\\Alice",
      localAppData: "C:\\Users\\Alice\\AppData\\Local",
      appData: "C:\\Users\\Alice\\AppData\\Roaming"
    });

    expect(
      roots.some(
        (r) =>
          r.browser.id === "chrome" &&
          r.userDataDir === "C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data"
      )
    ).toBe(true);
    expect(
      roots.some(
        (r) =>
          r.browser.id === "opera-gx" &&
          r.userDataDir === "C:\\Users\\Alice\\AppData\\Roaming\\Opera Software\\Opera GX Stable"
      )
    ).toBe(true);
    expect(
      roots.some(
        (r) =>
          r.browser.id === "firefox" &&
          r.userDataDir === "C:\\Users\\Alice\\AppData\\Roaming\\Mozilla\\Firefox"
      )
    ).toBe(true);
    expect(
      roots.some(
        (r) => r.browser.id === "zen" && r.userDataDir === "C:\\Users\\Alice\\AppData\\Roaming\\zen"
      )
    ).toBe(true);
  });

  it("parses Windows PowerShell Win32_Process JSON and matches running browser executables", () => {
    const psOutput = JSON.stringify([
      {
        ProcessId: 1200,
        Name: "chrome.exe",
        CommandLine:
          '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --profile-directory=Default'
      },
      {
        ProcessId: 1300,
        Name: "firefox.exe",
        CommandLine: '"C:\\Program Files\\Mozilla Firefox\\firefox.exe"'
      },
      { ProcessId: 1400, Name: "explorer.exe", CommandLine: "C:\\Windows\\explorer.exe" }
    ]);

    const raw = parseWindowsProcessJson(psOutput);
    expect(raw).toHaveLength(3);

    const matchedChrome = matchBrowserProcesses(raw, ["chrome"], "win32");
    expect(matchedChrome).toHaveLength(1);
    expect(matchedChrome[0].pid).toBe(1200);

    const matchedAll = matchBrowserProcesses(raw, undefined, "win32");
    expect(matchedAll.map((m) => m.matchedBrowserId)).toEqual(["chrome", "firefox"]);
  });
});

describe("Stdio JSON-RPC Sidecar Integration", () => {
  it("communicates exclusively over stdin/stdout JSON-RPC (zero TCP ports)", async () => {
    const thisDir = path.dirname(fileURLToPath(import.meta.url));
    const sidecarJs = path.resolve(thisDir, "../dist/rpc/stdio-server.js");
    const tmpProfile = await fs.mkdtemp(path.join(os.tmpdir(), "sw-rpc-test-"));
    tempDirs.push(tmpProfile);

    await fs.writeFile(
      path.join(tmpProfile, "Preferences"),
      JSON.stringify({ profile: { content_settings: { exceptions: { cookies: {} } } } })
    );
    const blocklistPath = path.join(tmpProfile, "blocklist.json");

    const child = spawn(process.execPath, [sidecarJs], {
      stdio: ["pipe", "pipe", "pipe"]
    });

    const pending = new Map<number, (val: unknown) => void>();
    let buffer = "";
    child.stdout.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      let nl = buffer.indexOf("\n");
      while (nl !== -1) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (line) {
          const msg = JSON.parse(line) as { id: number; result?: unknown; error?: unknown };
          const resolver = pending.get(msg.id);
          if (resolver) {
            pending.delete(msg.id);
            resolver(msg);
          }
        }
        nl = buffer.indexOf("\n");
      }
    });

    let seq = 1;
    const callRpc = (method: string, params: Record<string, unknown> = {}) => {
      const id = seq++;
      return new Promise<{ id: number; result?: unknown; error?: { message: string } }>(
        (resolve) => {
          pending.set(id, resolve as (val: unknown) => void);
          child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
        }
      );
    };

    try {
      const ping = await callRpc("ping");
      expect((ping.result as { ok: boolean }).ok).toBe(true);

      const scan = await callRpc("audit.scan", {
        customProfileDirs: [{ path: tmpProfile, engine: "chromium", browserName: "RPC Chrome" }],
        blocklistPath
      });
      const report = scan.result as { profilesDiscovered: unknown[]; workers: unknown[] };
      expect(report.profilesDiscovered).toHaveLength(1);
      expect(report.workers).toHaveLength(0);

      const blockRes = await callRpc("blocker.block", {
        origin: "https://rpc-blocked.example",
        force: true,
        blocklistPath
      });
      expect((blockRes.result as Array<{ success: boolean }>)[0].success).toBe(true);

      const listBlocked = await callRpc("blocker.list", { blocklistPath });
      expect((listBlocked.result as Array<{ origin: string }>)[0].origin).toBe(
        "https://rpc-blocked.example"
      );

      const unknownMethod = await callRpc("nonexistent.method");
      expect(unknownMethod.error?.message).toContain("Method not found");
    } finally {
      child.kill();
    }
  });
});

describe("Extension Display Name Resolution (Chromium & Firefox)", () => {
  it("resolves Chromium extension names from Preferences, Extensions manifest.json, _locales __MSG__, and built-in IDs", async () => {
    const profileDir = await fs.mkdtemp(path.join(os.tmpdir(), "sw-ext-ch-"));
    tempDirs.push(profileDir);

    const extIdLocalized = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
    const extIdManifestOnly = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const extVerDir = path.join(profileDir, "Extensions", extIdLocalized, "1.61.2_0");
    await fs.mkdir(path.join(extVerDir, "_locales", "en"), { recursive: true });
    await fs.writeFile(
      path.join(extVerDir, "_locales", "en", "messages.json"),
      JSON.stringify({ extName: { message: "uBlock Origin" } })
    );

    const ext2VerDir = path.join(profileDir, "Extensions", extIdManifestOnly, "2.0.0_0");
    await fs.mkdir(ext2VerDir, { recursive: true });
    await fs.writeFile(
      path.join(ext2VerDir, "manifest.json"),
      JSON.stringify({ name: "Bitwarden Password Manager", version: "2.0.0" })
    );

    await fs.writeFile(
      path.join(profileDir, "Preferences"),
      JSON.stringify({
        extensions: {
          settings: {
            [extIdLocalized]: {
              path: `${extIdLocalized}/1.61.2_0`,
              manifest: {
                name: "__MSG_extName__",
                default_locale: "en",
                version: "1.61.2"
              }
            }
          }
        }
      })
    );

    const map = await loadChromiumExtensionMap(profileDir);
    expect(map.get(extIdLocalized)?.name).toBe("uBlock Origin");
    expect(map.get(extIdLocalized)?.version).toBe("1.61.2");
    expect(map.get(extIdManifestOnly)?.name).toBe("Bitwarden Password Manager");
    expect(map.get("mnojpmjdmbbfmejpflffifhffcmidifd")?.name).toBe("Brave Extension (Shields)");
    expect(extractExtensionIdFromUrl(`chrome-extension://${extIdLocalized}/sw.js`)).toEqual({
      scheme: "chrome-extension",
      id: extIdLocalized
    });
  });

  it("resolves Firefox moz-extension UUIDs via prefs.js + extensions.json and parses moz-extension serviceworker.txt entries", async () => {
    const profileDir = await fs.mkdtemp(path.join(os.tmpdir(), "sw-ext-ff-"));
    tempDirs.push(profileDir);

    const uuid = "d2e2470c-d6a7-4a9b-a610-e4625a8f3ab1";
    await fs.writeFile(
      path.join(profileDir, "prefs.js"),
      `user_pref("extensions.webextensions.uuids", "{\\"uBlock0@raymondhill.net\\":\\"${uuid}\\"}");\n`
    );
    await fs.writeFile(
      path.join(profileDir, "extensions.json"),
      JSON.stringify({
        addons: [
          {
            id: "uBlock0@raymondhill.net",
            version: "1.61.2",
            defaultLocale: { name: "uBlock Origin" }
          }
        ]
      })
    );

    const map = await loadFirefoxExtensionMap(profileDir);
    expect(map.get(uuid)).toEqual({
      id: uuid,
      addonId: "uBlock0@raymondhill.net",
      name: "uBlock Origin",
      version: "1.61.2"
    });

    const swTxt = parseServiceWorkerTxt(
      [
        "11",
        "",
        `moz-extension://${uuid}/`,
        `moz-extension://${uuid}/background.js`,
        "true",
        "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
        "#"
      ].join("\n")
    );
    expect(swTxt.entries).toHaveLength(1);
    expect(swTxt.entries[0].scope).toBe(`moz-extension://${uuid}/`);
    expect(swTxt.entries[0].scriptSpec).toBe(`moz-extension://${uuid}/background.js`);
  });
});
