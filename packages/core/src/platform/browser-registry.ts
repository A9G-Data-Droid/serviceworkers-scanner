import os from "node:os";
import path from "node:path";
import type { BrowserDefinition, DistributionChannel, PlatformKind } from "../types/index.js";

export interface PlatformEnv {
  platform: PlatformKind;
  homeDir: string;
  localAppData?: string;
  appData?: string;
}

export function getDefaultPlatformEnv(): PlatformEnv {
  const platform =
    process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux";
  return {
    platform,
    homeDir: os.homedir(),
    localAppData: process.env.LOCALAPPDATA,
    appData: process.env.APPDATA
  };
}

export const BROWSER_REGISTRY: readonly BrowserDefinition[] = [
  // Chromium-family browsers
  {
    id: "chrome",
    name: "Google Chrome",
    engine: "chromium",
    processNames: {
      linux: ["chrome", "google-chrome", "google-chrome-stable"],
      win32: ["chrome.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/google-chrome" },
      { channel: "flatpak", relativeToHome: ".var/app/com.google.Chrome/config/google-chrome" }
    ],
    windowsPaths: [{ envVar: "LOCALAPPDATA", relativePath: "Google\\Chrome\\User Data" }]
  },
  {
    id: "chrome-beta",
    name: "Google Chrome Beta",
    engine: "chromium",
    processNames: {
      linux: ["chrome", "google-chrome-beta"],
      win32: ["chrome.exe"]
    },
    linuxPaths: [{ channel: "native", relativeToHome: ".config/google-chrome-beta" }],
    windowsPaths: [{ envVar: "LOCALAPPDATA", relativePath: "Google\\Chrome Beta\\User Data" }]
  },
  {
    id: "chrome-canary",
    name: "Google Chrome Canary / Unstable",
    engine: "chromium",
    processNames: {
      linux: ["chrome", "google-chrome-unstable"],
      win32: ["chrome.exe"]
    },
    linuxPaths: [{ channel: "native", relativeToHome: ".config/google-chrome-unstable" }],
    windowsPaths: [{ envVar: "LOCALAPPDATA", relativePath: "Google\\Chrome SxS\\User Data" }]
  },
  {
    id: "brave",
    name: "Brave Browser",
    engine: "chromium",
    processNames: {
      linux: ["brave", "brave-browser", "brave-browser-stable"],
      win32: ["brave.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/BraveSoftware/Brave-Browser" },
      {
        channel: "flatpak",
        relativeToHome: ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"
      },
      { channel: "snap", relativeToHome: "snap/brave/current/.config/BraveSoftware/Brave-Browser" }
    ],
    windowsPaths: [
      { envVar: "LOCALAPPDATA", relativePath: "BraveSoftware\\Brave-Browser\\User Data" }
    ]
  },
  {
    id: "brave-beta",
    name: "Brave Browser Beta",
    engine: "chromium",
    processNames: {
      linux: ["brave", "brave-browser-beta"],
      win32: ["brave.exe"]
    },
    linuxPaths: [{ channel: "native", relativeToHome: ".config/BraveSoftware/Brave-Browser-Beta" }],
    windowsPaths: [
      { envVar: "LOCALAPPDATA", relativePath: "BraveSoftware\\Brave-Browser-Beta\\User Data" }
    ]
  },
  {
    id: "brave-nightly",
    name: "Brave Browser Nightly",
    engine: "chromium",
    processNames: {
      linux: ["brave", "brave-browser-nightly"],
      win32: ["brave.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/BraveSoftware/Brave-Browser-Nightly" }
    ],
    windowsPaths: [
      { envVar: "LOCALAPPDATA", relativePath: "BraveSoftware\\Brave-Browser-Nightly\\User Data" }
    ]
  },
  {
    id: "chromium",
    name: "Chromium",
    engine: "chromium",
    processNames: {
      linux: ["chromium", "chromium-browser", "chrome"],
      win32: ["chrome.exe", "chromium.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/chromium" },
      { channel: "flatpak", relativeToHome: ".var/app/org.chromium.Chromium/config/chromium" },
      { channel: "snap", relativeToHome: "snap/chromium/common/chromium" }
    ],
    windowsPaths: [{ envVar: "LOCALAPPDATA", relativePath: "Chromium\\User Data" }]
  },
  {
    id: "edge",
    name: "Microsoft Edge",
    engine: "chromium",
    processNames: {
      linux: ["msedge", "microsoft-edge", "microsoft-edge-stable"],
      win32: ["msedge.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/microsoft-edge" },
      { channel: "flatpak", relativeToHome: ".var/app/com.microsoft.Edge/config/microsoft-edge" }
    ],
    windowsPaths: [{ envVar: "LOCALAPPDATA", relativePath: "Microsoft\\Edge\\User Data" }]
  },
  {
    id: "vivaldi",
    name: "Vivaldi",
    engine: "chromium",
    processNames: {
      linux: ["vivaldi-bin", "vivaldi", "vivaldi-stable"],
      win32: ["vivaldi.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/vivaldi" },
      { channel: "flatpak", relativeToHome: ".var/app/com.vivaldi.Vivaldi/config/vivaldi" }
    ],
    windowsPaths: [{ envVar: "LOCALAPPDATA", relativePath: "Vivaldi\\User Data" }]
  },
  {
    id: "opera",
    name: "Opera",
    engine: "chromium",
    singleProfileRoot: true,
    processNames: {
      linux: ["opera"],
      win32: ["opera.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".config/opera" },
      { channel: "flatpak", relativeToHome: ".var/app/com.opera.Opera/config/opera" }
    ],
    windowsPaths: [{ envVar: "APPDATA", relativePath: "Opera Software\\Opera Stable" }]
  },
  {
    id: "opera-gx",
    name: "Opera GX",
    engine: "chromium",
    singleProfileRoot: true,
    processNames: {
      linux: ["opera"],
      win32: ["opera.exe"]
    },
    linuxPaths: [],
    windowsPaths: [{ envVar: "APPDATA", relativePath: "Opera Software\\Opera GX Stable" }]
  },
  // Gecko-family browsers
  {
    id: "firefox",
    name: "Mozilla Firefox",
    engine: "gecko",
    processNames: {
      linux: ["firefox", "firefox-bin", "firefox-esr"],
      win32: ["firefox.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".mozilla/firefox" },
      { channel: "snap", relativeToHome: "snap/firefox/common/.mozilla/firefox" },
      { channel: "flatpak", relativeToHome: ".var/app/org.mozilla.firefox/.mozilla/firefox" }
    ],
    windowsPaths: [{ envVar: "APPDATA", relativePath: "Mozilla\\Firefox" }]
  },
  {
    id: "librewolf",
    name: "LibreWolf",
    engine: "gecko",
    processNames: {
      linux: ["librewolf", "librewolf-bin"],
      win32: ["librewolf.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".librewolf" },
      { channel: "flatpak", relativeToHome: ".var/app/io.gitlab.librewolf-community/.librewolf" }
    ],
    windowsPaths: [{ envVar: "APPDATA", relativePath: "librewolf" }]
  },
  {
    id: "waterfox",
    name: "Waterfox",
    engine: "gecko",
    processNames: {
      linux: ["waterfox", "waterfox-bin"],
      win32: ["waterfox.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".waterfox" },
      { channel: "flatpak", relativeToHome: ".var/app/net.waterfox.waterfox/.waterfox" }
    ],
    windowsPaths: [{ envVar: "APPDATA", relativePath: "Waterfox" }]
  },
  {
    id: "zen",
    name: "Zen Browser",
    engine: "gecko",
    processNames: {
      linux: ["zen", "zen-bin", "zen-browser"],
      win32: ["zen.exe"]
    },
    linuxPaths: [
      { channel: "native", relativeToHome: ".zen" },
      { channel: "flatpak", relativeToHome: ".var/app/io.github.zen_browser.zen/.zen" }
    ],
    windowsPaths: [{ envVar: "APPDATA", relativePath: "zen" }]
  }
];

export interface ResolvedBrowserRoot {
  browser: BrowserDefinition;
  channel: DistributionChannel;
  userDataDir: string;
}

export function resolveBrowserRoots(
  env: PlatformEnv = getDefaultPlatformEnv(),
  browserFilter?: string[]
): ResolvedBrowserRoot[] {
  const filterSet =
    browserFilter && browserFilter.length > 0
      ? new Set(browserFilter.map((b) => b.toLowerCase()))
      : null;

  const results: ResolvedBrowserRoot[] = [];
  const pathImpl = env.platform === "win32" ? path.win32 : path.posix;

  for (const browser of BROWSER_REGISTRY) {
    if (filterSet && !filterSet.has(browser.id) && !filterSet.has(browser.engine)) {
      continue;
    }

    if (env.platform === "win32") {
      for (const winPath of browser.windowsPaths) {
        const base = winPath.envVar === "LOCALAPPDATA" ? env.localAppData : env.appData;
        if (!base) continue;
        results.push({
          browser,
          channel: "native",
          userDataDir: pathImpl.join(base, winPath.relativePath)
        });
      }
    } else if (env.platform === "linux") {
      for (const linuxPath of browser.linuxPaths) {
        results.push({
          browser,
          channel: linuxPath.channel,
          userDataDir: pathImpl.join(env.homeDir, linuxPath.relativeToHome)
        });
      }
    }
  }

  return results;
}

export function getBrowserDefinition(browserId: string): BrowserDefinition | undefined {
  return BROWSER_REGISTRY.find((b) => b.id === browserId);
}
