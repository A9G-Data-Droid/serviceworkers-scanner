import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  type SortingState,
  useReactTable
} from "@tanstack/react-table";
import type React from "react";
import { useEffect, useMemo, useState } from "react";
import { formatIpcError, type SidecarDiagnosticsView, sidecarApi } from "./ipc";
import type {
  AuditedWorkerView,
  AuditReportView,
  BlocklistRecordView,
  QuarantineEntryView,
  ThreatLevel
} from "./types";

const columnHelper = createColumnHelper<AuditedWorkerView>();

const BACKGROUND_TRIGGER_DESCRIPTIONS: Record<string, string> = {
  push: "Web Push — remote server can wake this script at any time while the browser is open",
  "push:onBackgroundMessage":
    "Push SDK (onBackgroundMessage) — wakes in the background when a push message arrives",
  pushsubscriptionchange:
    "Push Subscription Change — wakes in the background when push keys rotate",
  periodicsync:
    "Periodic Background Sync — wakes on a recurring background timer even with no tab open",
  sync: "Background Sync — wakes in the background after you close the site (e.g. on network change)",
  backgroundfetchsuccess:
    "Background Fetch — continues downloading and runs code after you leave the site",
  backgroundfetchfail: "Background Fetch — runs failure handler after you leave the site",
  backgroundfetchabort: "Background Fetch — runs abort handler after you leave the site",
  backgroundfetchclick: "Background Fetch — wakes from background download UI",
  notificationclick: "Notification Click — wakes when clicking a browser/OS notification",
  notificationclose: "Notification Close — wakes when dismissing a browser/OS notification",
  canmakepayment: "Payment Handler — wakes during checkout on other websites",
  paymentrequest: "Payment Handler — wakes to process payment requests on other websites",
  "ext:alarms": "Extension Alarms — wakes on a recurring schedule regardless of open sites",
  "ext:onStartup": "Extension Startup — runs automatically whenever the browser starts",
  "ext:webRequest": "Extension WebRequest — observes/intercepts network traffic across sites",
  "ext:webNavigation": "Extension WebNavigation — wakes on navigation events across tabs",
  "ext:tabs": "Extension Tabs — wakes on tab activity across all browsing",
  "ext:idle": "Extension Idle — wakes on system idle/active state changes"
};

function describeBackgroundTrigger(trigger: string): string {
  return (
    BACKGROUND_TRIGGER_DESCRIPTIONS[trigger] ??
    "Registers a background/off-site event handler that can wake without the site open"
  );
}

export const App: React.FC = () => {
  const [report, setReport] = useState<AuditReportView | null>(null);
  const [quarantine, setQuarantine] = useState<QuarantineEntryView[]>([]);
  const [blocked, setBlocked] = useState<BlocklistRecordView[]>([]);
  const [activeTab, setActiveTab] = useState<"audit" | "quarantine" | "blocklist">("audit");

  const [browserFilter, setBrowserFilter] = useState<string>("ALL");
  const [threatFilter, setThreatFilter] = useState<string>("ALL");
  const [backgroundFilter, setBackgroundFilter] = useState<"ALL" | "BACKGROUND" | "ONSITE">("ALL");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [inspectedId, setInspectedId] = useState<string | null>(null);
  const [inspectedScriptIdx, setInspectedScriptIdx] = useState<number>(0);
  const [codeTab, setCodeTab] = useState<"findings" | "raw" | "deobfuscated">("findings");
  const [blockOnDelete, setBlockOnDelete] = useState(true);
  const [pendingDelete, setPendingDelete] = useState<{
    mode: "selected" | "all";
    targets: AuditedWorkerView[];
  } | null>(null);
  const [sorting, setSorting] = useState<SortingState>([]);
  const [status, setStatus] = useState<string>("Initializing isolated stdio JSON-RPC sidecar...");
  const [busy, setBusy] = useState(false);

  const [sidecarError, setSidecarError] = useState<string | null>(null);
  const [diagnostics, setDiagnostics] = useState<SidecarDiagnosticsView | null>(null);
  const [showDiagnostics, setShowDiagnostics] = useState(false);

  const loadDiagnostics = async () => {
    try {
      const diag = await sidecarApi.getDiagnostics();
      setDiagnostics(diag);
      return diag;
    } catch {
      return null;
    }
  };

  const formatScanStatus = (prefix: string, rep: AuditReportView) => {
    const ms = rep.summary.durationMs !== undefined ? ` in ${rep.summary.durationMs}ms` : "";
    const cacheNote =
      rep.summary.scanCacheHits !== undefined
        ? ` (${rep.summary.scanCacheHits} cached by SHA-256, ${rep.summary.scanCacheMisses ?? 0} scanned)`
        : "";
    return `${prefix}${ms}: ${rep.workers.length} Service Worker(s) across ${rep.profilesDiscovered.length} profile(s)${cacheNote}.`;
  };

  const runScan = async (noCache = false) => {
    setBusy(true);
    setSidecarError(null);
    setStatus(
      noCache
        ? "Running full uncached scan across all browser profiles..."
        : "Connecting to Node.js stdio sidecar and scanning local browser profiles..."
    );
    try {
      await sidecarApi.ping();
      const [rep, q, b] = await Promise.all([
        sidecarApi.scan({ noCache }),
        sidecarApi.listQuarantine(),
        sidecarApi.listBlocked()
      ]);
      setReport(rep);
      setQuarantine(q);
      setBlocked(b);
      setSelectedIds(new Set());
      if (rep.workers.length > 0) setInspectedId(rep.workers[0].registration.id);
      setStatus(formatScanStatus("Scan complete", rep));
      void loadDiagnostics();
    } catch (err) {
      const msg = formatIpcError(err);
      setSidecarError(msg);
      setShowDiagnostics(true);
      setStatus(`Sidecar failed: ${msg.split("\n")[0]}`);
      void loadDiagnostics();
    } finally {
      setBusy(false);
    }
  };

  const refreshAfterMutation = async (affectedProfileDirs: string[], prefix: string) => {
    const [rep, q, b] = await Promise.all([
      sidecarApi.refreshProfiles(affectedProfileDirs),
      sidecarApi.listQuarantine(),
      sidecarApi.listBlocked()
    ]);
    setReport(rep);
    setQuarantine(q);
    setBlocked(b);
    setSelectedIds(new Set());
    if (inspectedId && !rep.workers.some((w) => w.registration.id === inspectedId)) {
      setInspectedId(rep.workers[0]?.registration.id ?? null);
    }
    setStatus(formatScanStatus(prefix, rep));
  };

  useEffect(() => {
    void runScan();
  }, []);

  const filteredWorkers = useMemo(() => {
    if (!report) return [];
    return report.workers.filter((w) => {
      if (browserFilter !== "ALL" && w.registration.browserName !== browserFilter) {
        return false;
      }
      if (threatFilter !== "ALL" && w.scan.threatLevel !== (threatFilter as ThreatLevel)) {
        return false;
      }
      if (backgroundFilter === "BACKGROUND" && !w.scan.runsInBackground) {
        return false;
      }
      if (backgroundFilter === "ONSITE" && w.scan.runsInBackground) {
        return false;
      }
      return true;
    });
  }, [report, browserFilter, threatFilter, backgroundFilter]);

  const inspectedWorker = useMemo(
    () =>
      filteredWorkers.find((w) => w.registration.id === inspectedId) ?? filteredWorkers[0] ?? null,
    [filteredWorkers, inspectedId]
  );

  const allFilteredSelected =
    filteredWorkers.length > 0 && filteredWorkers.every((w) => selectedIds.has(w.registration.id));

  const columns = useMemo(
    () => [
      columnHelper.display({
        id: "select",
        header: () => (
          <input
            type="checkbox"
            title="Select / deselect all filtered Service Workers"
            checked={allFilteredSelected}
            onChange={(e) => {
              e.stopPropagation();
              if (allFilteredSelected) {
                setSelectedIds(new Set());
              } else {
                setSelectedIds(new Set(filteredWorkers.map((w) => w.registration.id)));
              }
            }}
          />
        ),
        cell: ({ row }) => {
          const id = row.original.registration.id;
          return (
            <input
              type="checkbox"
              checked={selectedIds.has(id)}
              onClick={(e) => e.stopPropagation()}
              onChange={() => {
                setSelectedIds((prev) => {
                  const next = new Set(prev);
                  if (next.has(id)) next.delete(id);
                  else next.add(id);
                  return next;
                });
              }}
            />
          );
        }
      }),
      columnHelper.accessor((row) => row.scan.threatLevel, {
        id: "threatLevel",
        header: "Threat",
        cell: (info) => <span className={`pill pill-${info.getValue()}`}>{info.getValue()}</span>
      }),
      columnHelper.accessor((row) => (row.scan.runsInBackground ? 1 : 0), {
        id: "runsInBackground",
        header: "Off-Site",
        cell: ({ row }) => {
          const { runsInBackground, backgroundTriggers } = row.original.scan;
          if (!runsInBackground) {
            return <span style={{ color: "var(--muted)" }}>—</span>;
          }
          return (
            <div title={backgroundTriggers.map(describeBackgroundTrigger).join("\n")}>
              <span className="pill pill-BG">OFF-SITE</span>
              <div style={{ color: "var(--muted)", fontSize: 11, marginTop: 2 }}>
                {backgroundTriggers.slice(0, 2).join(", ")}
                {backgroundTriggers.length > 2 ? ` +${backgroundTriggers.length - 2}` : ""}
              </div>
            </div>
          );
        }
      }),
      columnHelper.accessor((row) => row.scan.score, {
        id: "score",
        header: "Score"
      }),
      columnHelper.accessor((row) => row.registration.browserName, {
        id: "browser",
        header: "Browser"
      }),
      columnHelper.accessor(
        (row) =>
          row.registration.extensionInfo
            ? `${row.registration.extensionInfo.name} (${row.registration.scopeUrl})`
            : row.registration.scopeUrl,
        {
          id: "scope",
          header: "Extension / Origin",
          cell: ({ row }) => {
            const ext = row.original.registration.extensionInfo;
            if (ext) {
              return (
                <div>
                  <span className="pill pill-EXT">EXT</span> <strong>{ext.name}</strong>
                  {ext.version ? (
                    <span style={{ color: "var(--muted)", marginLeft: 6 }}>v{ext.version}</span>
                  ) : null}
                  <div style={{ color: "var(--muted)", fontSize: 11, marginTop: 2 }}>
                    {row.original.registration.scopeUrl}
                  </div>
                </div>
              );
            }
            return row.original.registration.scopeUrl;
          }
        }
      ),
      columnHelper.accessor((row) => row.isBlockedTier1, {
        id: "blocked",
        header: "Tier-1 Block",
        cell: (info) => (info.getValue() ? "BLOCKED" : "—")
      })
    ],
    [selectedIds, allFilteredSelected, filteredWorkers]
  );

  const table = useReactTable({
    data: filteredWorkers,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel()
  });

  const requestDeleteSelected = () => {
    const targets =
      selectedIds.size > 0
        ? filteredWorkers.filter((w) => selectedIds.has(w.registration.id))
        : inspectedWorker
          ? [inspectedWorker]
          : [];
    if (targets.length === 0) return;
    setPendingDelete({ mode: "selected", targets });
  };

  const requestDeleteAll = () => {
    if (!report || report.workers.length === 0) return;
    setPendingDelete({ mode: "all", targets: report.workers });
  };

  const executeConfirmedDelete = async () => {
    if (!pendingDelete) return;
    const { mode, targets } = pendingDelete;
    setPendingDelete(null);
    setBusy(true);
    try {
      const results =
        mode === "all"
          ? await sidecarApi.removeAll({
              blockAfterRemoval: blockOnDelete
            })
          : await sidecarApi.removeWorkers({
              workerIds: targets.map((t) => t.registration.id),
              blockAfterRemoval: blockOnDelete
            });
      const failed = results.filter((r) => !r.success);
      if (failed.length > 0) {
        setStatus(
          mode === "all"
            ? `Delete All halted: ${failed[0].error}`
            : `Removal blocked: ${failed[0].error}`
        );
      } else {
        const affectedProfiles = Array.from(
          new Set(results.map((r) => r.profileDir).filter((p): p is string => Boolean(p)))
        );
        await refreshAfterMutation(
          affectedProfiles,
          mode === "all"
            ? `Deleted all ${results.length} Service Worker(s)`
            : `Removed ${results.length} Service Worker(s)`
        );
      }
    } catch (err) {
      const msg = formatIpcError(err);
      setSidecarError(msg);
      setStatus(`Error: ${msg}`);
    } finally {
      setBusy(false);
    }
  };

  const browserNames = Object.keys(report?.summary.byBrowser ?? {});

  return (
    <div className="layout">
      <header className="topbar">
        <div>
          <h1 style={{ display: "inline" }}>SERVICE WORKER SECURITY AUDITOR</h1>
          <span className="badge-zero">
            ISOLATED WEBVIEW · ZERO TCP PORTS · worker-src &apos;none&apos;
          </span>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className={activeTab === "audit" ? "primary" : ""}
            onClick={() => setActiveTab("audit")}
          >
            Audit ({report?.summary.totalWorkers ?? 0})
          </button>
          <button
            type="button"
            className={activeTab === "quarantine" ? "primary" : ""}
            onClick={() => setActiveTab("quarantine")}
          >
            Quarantine ({quarantine.length})
          </button>
          <button
            type="button"
            className={activeTab === "blocklist" ? "primary" : ""}
            onClick={() => setActiveTab("blocklist")}
          >
            Tier-1 Blocklist ({blocked.length})
          </button>
          <button
            type="button"
            onClick={() => {
              const next = !showDiagnostics;
              setShowDiagnostics(next);
              if (next) void loadDiagnostics();
            }}
          >
            {showDiagnostics ? "Hide Diagnostics" : "Diagnostics"}
          </button>
          <button type="button" className="primary" disabled={busy} onClick={() => void runScan()}>
            {busy ? "Scanning..." : "Rescan"}
          </button>
        </div>
      </header>

      {(sidecarError || showDiagnostics) && (
        <section className={sidecarError ? "error-panel" : "diag-panel"}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>
              {sidecarError ? "Sidecar Connection / Runtime Error" : "Sidecar Runtime Diagnostics"}
            </strong>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="primary"
                disabled={busy}
                onClick={() => void runScan()}
              >
                Retry Scan
              </button>
              <button type="button" onClick={() => void loadDiagnostics()}>
                Refresh Diagnostics
              </button>
              {!sidecarError && (
                <button type="button" onClick={() => setShowDiagnostics(false)}>
                  Close
                </button>
              )}
            </div>
          </div>

          {sidecarError && (
            <pre className="code-block error-pre" style={{ marginTop: 8 }}>
              {sidecarError}
            </pre>
          )}

          {diagnostics && (
            <div className="diag-grid">
              <div>
                <strong>Node.js Binary:</strong>{" "}
                {diagnostics.nodeBin ? (
                  <span style={{ color: "var(--clean)" }}>
                    {diagnostics.nodeBin} ({diagnostics.nodeVersion})
                  </span>
                ) : (
                  <span style={{ color: "var(--critical)" }}>
                    Not found — {diagnostics.nodeError}
                  </span>
                )}
              </div>
              <div>
                <strong>Sidecar Script:</strong>{" "}
                {diagnostics.sidecarPath ? (
                  <span style={{ color: "var(--clean)" }}>{diagnostics.sidecarPath}</span>
                ) : (
                  <span style={{ color: "var(--critical)" }}>
                    Not found — {diagnostics.sidecarError}
                  </span>
                )}
              </div>
              <div>
                <strong>Sidecar Status:</strong>{" "}
                {diagnostics.sidecarRunning ? "Running (stdio JSON-RPC)" : "Stopped"}
              </div>

              {diagnostics.hints.length > 0 && (
                <div className="notice" style={{ marginTop: 6 }}>
                  <strong>How to fix:</strong>
                  <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                    {diagnostics.hints.map((h, idx) => (
                      <li key={idx} style={{ marginBottom: 4 }}>
                        {h}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {diagnostics.recentStderr.length > 0 && (
                <details open={Boolean(sidecarError)}>
                  <summary style={{ cursor: "pointer", marginTop: 6 }}>
                    Recent Sidecar Stderr ({diagnostics.recentStderr.length} lines)
                  </summary>
                  <pre className="code-block" style={{ maxHeight: 140, marginTop: 4 }}>
                    {diagnostics.recentStderr.join("\n")}
                  </pre>
                </details>
              )}

              <details>
                <summary style={{ cursor: "pointer", marginTop: 6, color: "var(--muted)" }}>
                  Searched Paths (Node: {diagnostics.nodeSearched.length}, Sidecar:{" "}
                  {diagnostics.sidecarSearched.length})
                </summary>
                <pre className="code-block" style={{ maxHeight: 160, marginTop: 4 }}>
                  {[
                    "=== Node.js candidates ===",
                    ...diagnostics.nodeSearched,
                    "",
                    "=== Sidecar candidates ===",
                    ...diagnostics.sidecarSearched
                  ].join("\n")}
                </pre>
              </details>
            </div>
          )}
        </section>
      )}

      {activeTab === "audit" && (
        <>
          <div className="toolbar">
            <label>
              Browser:{" "}
              <select
                value={browserFilter}
                onChange={(e) => {
                  setBrowserFilter(e.target.value);
                  setSelectedIds(new Set());
                }}
              >
                <option value="ALL">All Browsers</option>
                {browserNames.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Threat:{" "}
              <select
                value={threatFilter}
                onChange={(e) => {
                  setThreatFilter(e.target.value);
                  setSelectedIds(new Set());
                }}
              >
                <option value="ALL">All Levels</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="UNEXTRACTED">UNEXTRACTED</option>
                <option value="CLEAN">CLEAN</option>
              </select>
            </label>
            <label>
              Execution:{" "}
              <select
                value={backgroundFilter}
                onChange={(e) => {
                  setBackgroundFilter(e.target.value as "ALL" | "BACKGROUND" | "ONSITE");
                  setSelectedIds(new Set());
                }}
              >
                <option value="ALL">All Modes</option>
                <option value="BACKGROUND">
                  Runs Off-Site ({report?.summary.backgroundWorkersCount ?? 0})
                </option>
                <option value="ONSITE">On-Site Only</option>
              </select>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
              <input
                type="checkbox"
                checked={blockOnDelete}
                onChange={(e) => setBlockOnDelete(e.target.checked)}
              />
              Apply Tier-1 Re-Install Block on Delete
            </label>
            <button
              type="button"
              className="danger"
              disabled={busy || (!inspectedWorker && selectedIds.size === 0)}
              onClick={requestDeleteSelected}
            >
              Delete Selected ({selectedIds.size || (inspectedWorker ? 1 : 0)})
            </button>
            <button
              type="button"
              className="danger"
              disabled={busy || !report || report.workers.length === 0}
              onClick={requestDeleteAll}
            >
              Delete All ({report?.workers.length ?? 0})
            </button>
          </div>

          <div className="main-split">
            <div className="table-pane">
              {busy && !report ? (
                <div className="empty-state">
                  <h3>Scanning Local Browsers...</h3>
                  <p>
                    Taking read-only snapshots of Chromium (Chrome, Brave, Edge, Vivaldi, Opera) and
                    Gecko (Firefox, LibreWolf, Waterfox, Zen) profiles.
                  </p>
                </div>
              ) : !report ? (
                <div className="empty-state">
                  <h3>No Audit Report Loaded</h3>
                  <p>
                    The Node.js sidecar could not complete a scan. Review the error and remediation
                    steps in the diagnostics banner above, then click <strong>Retry Scan</strong>.
                  </p>
                </div>
              ) : filteredWorkers.length === 0 ? (
                <div className="empty-state">
                  <h3>
                    {report.workers.length === 0
                      ? "No Service Workers Found"
                      : "No Service Workers Match Current Filter"}
                  </h3>
                  <p>
                    Scanned <strong>{report.profilesDiscovered.length}</strong> browser profile(s)
                    on <code>{report.platform}</code>.
                  </p>
                  {report.profilesDiscovered.length > 0 ? (
                    <ul style={{ textAlign: "left", display: "inline-block" }}>
                      {report.profilesDiscovered.map((p) => (
                        <li key={p.id}>
                          <strong>{p.browserName}</strong> ({p.profileDisplayName}) —{" "}
                          <code>{p.profileDir}</code>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p style={{ color: "var(--muted)" }}>
                      No browser profiles were detected in standard locations. If you use a
                      custom/portable profile, scan it via CLI:{" "}
                      <code>node packages/tui/dist/index.js --profile-dir /path/to/profile</code>
                    </p>
                  )}
                  {report.errors.length > 0 && (
                    <div className="notice" style={{ textAlign: "left", marginTop: 12 }}>
                      <strong>Scan Warnings ({report.errors.length}):</strong>
                      <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                        {report.errors.slice(0, 6).map((e, i) => (
                          <li key={i}>
                            {e.browserId ? `[${e.browserId}] ` : ""}
                            {e.message}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <table>
                  <thead>
                    {table.getHeaderGroups().map((hg) => (
                      <tr key={hg.id}>
                        {hg.headers.map((header) => (
                          <th
                            key={header.id}
                            onClick={header.column.getToggleSortingHandler()}
                            style={{ cursor: "pointer" }}
                          >
                            {flexRender(header.column.columnDef.header, header.getContext())}
                          </th>
                        ))}
                      </tr>
                    ))}
                  </thead>
                  <tbody>
                    {table.getRowModel().rows.map((row) => (
                      <tr
                        key={row.id}
                        className={
                          row.original.registration.id === inspectedWorker?.registration.id
                            ? "selected-row"
                            : ""
                        }
                        onClick={() => {
                          setInspectedId(row.original.registration.id);
                          setInspectedScriptIdx(0);
                        }}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td key={cell.id}>
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <aside className="inspector-pane">
              {inspectedWorker ? (
                <>
                  <h2 style={{ marginTop: 0 }}>
                    <span className={`pill pill-${inspectedWorker.scan.threatLevel}`}>
                      {inspectedWorker.scan.threatLevel}
                    </span>{" "}
                    Score {inspectedWorker.scan.score}/100
                  </h2>
                  <p>
                    {inspectedWorker.registration.extensionInfo && (
                      <>
                        <strong>Extension:</strong> <span className="pill pill-EXT">EXT</span>{" "}
                        <strong>{inspectedWorker.registration.extensionInfo.name}</strong>
                        {inspectedWorker.registration.extensionInfo.version
                          ? ` (v${inspectedWorker.registration.extensionInfo.version})`
                          : ""}
                        {inspectedWorker.registration.extensionInfo.addonId
                          ? ` — ${inspectedWorker.registration.extensionInfo.addonId}`
                          : ""}
                        <br />
                      </>
                    )}
                    <strong>Origin:</strong> {inspectedWorker.registration.origin}
                    <br />
                    <strong>Browser:</strong> {inspectedWorker.registration.browserName} (
                    {inspectedWorker.registration.profileName})
                    <br />
                    <strong>Script:</strong> {inspectedWorker.registration.scriptUrl}
                    <br />
                    <strong>Extraction:</strong> {inspectedWorker.registration.extractionStatus} (
                    {inspectedWorker.registration.scripts.length} script(s))
                    <br />
                    <strong>Runs Off-Site:</strong>{" "}
                    {inspectedWorker.scan.runsInBackground ? (
                      <span className="pill pill-BG">
                        YES ({inspectedWorker.scan.backgroundTriggers.join(", ")})
                      </span>
                    ) : (
                      <span style={{ color: "var(--muted)" }}>No off-site wake handlers found</span>
                    )}
                  </p>
                  {inspectedWorker.scan.runsInBackground && (
                    <div className="bg-callout">
                      <strong>Runs When You Aren&apos;t On This Website:</strong>
                      <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                        {inspectedWorker.scan.backgroundTriggers.map((trigger) => (
                          <li key={trigger} style={{ marginBottom: 4 }}>
                            <code>{trigger}</code> — {describeBackgroundTrigger(trigger)}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {inspectedWorker.registration.extractionNotes &&
                    inspectedWorker.registration.extractionNotes.length > 0 && (
                      <div className="notice">
                        <strong>Extraction Notes:</strong>
                        <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>
                          {inspectedWorker.registration.extractionNotes.map((note, idx) => (
                            <li key={idx}>{note}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  {blockOnDelete && (
                    <div className="notice">
                      Tier-1 blocking denies cookies &amp; site storage in browser profile settings
                      to prevent Service Worker re-installation. Unblock anytime in Tier-1
                      Blocklist.
                    </div>
                  )}
                  <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
                    <button
                      type="button"
                      className={codeTab === "findings" ? "primary" : ""}
                      onClick={() => setCodeTab("findings")}
                    >
                      Findings ({inspectedWorker.scan.findings.length})
                    </button>
                    <button
                      type="button"
                      className={codeTab === "raw" ? "primary" : ""}
                      onClick={() => setCodeTab("raw")}
                    >
                      Raw Code
                    </button>
                    <button
                      type="button"
                      className={codeTab === "deobfuscated" ? "primary" : ""}
                      onClick={() => setCodeTab("deobfuscated")}
                    >
                      Deobfuscated
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void sidecarApi
                          .blockOrigin(inspectedWorker.registration.origin, "Blocked via GUI")
                          .then(() =>
                            refreshAfterMutation(
                              [],
                              `Tier-1 blocked ${inspectedWorker.registration.origin}`
                            )
                          )
                          .catch((err) => setStatus(`Block failed: ${formatIpcError(err)}`))
                      }
                    >
                      Block Origin (Tier-1)
                    </button>
                  </div>

                  {codeTab === "findings" ? (
                    inspectedWorker.scan.findings.length === 0 ? (
                      <p style={{ color: "var(--clean)" }}>No security findings detected.</p>
                    ) : (
                      inspectedWorker.scan.findings.map((f) => (
                        <div className="finding-card" key={f.id}>
                          <div>
                            <span className={`pill pill-${f.severity}`}>{f.severity}</span>{" "}
                            <strong>{f.title}</strong> (+{f.weight})
                          </div>
                          <div style={{ color: "var(--muted)", marginTop: 4 }}>{f.description}</div>
                          {f.snippet && (
                            <pre className="code-block" style={{ marginTop: 6 }}>
                              {f.snippet}
                            </pre>
                          )}
                        </div>
                      ))
                    )
                  ) : (
                    <>
                      {inspectedWorker.registration.scripts.length > 1 && (
                        <div style={{ marginBottom: 8 }}>
                          <label>
                            Script ({inspectedWorker.registration.scripts.length}):{" "}
                            <select
                              value={Math.min(
                                inspectedScriptIdx,
                                inspectedWorker.registration.scripts.length - 1
                              )}
                              onChange={(e) => setInspectedScriptIdx(Number(e.target.value))}
                            >
                              {inspectedWorker.registration.scripts.map((s, idx) => (
                                <option key={s.url + idx} value={idx}>
                                  {idx + 1}. {s.url} ({Math.round(s.sizeBytes / 1024)} KB)
                                </option>
                              ))}
                            </select>
                          </label>
                        </div>
                      )}
                      <pre className="code-block">
                        {(() => {
                          const activeScript =
                            inspectedWorker.registration.scripts[
                              Math.min(
                                inspectedScriptIdx,
                                Math.max(0, inspectedWorker.registration.scripts.length - 1)
                              )
                            ];
                          return codeTab === "deobfuscated"
                            ? (activeScript?.deobfuscatedCode ??
                                activeScript?.rawCode ??
                                "// Script unavailable")
                            : (activeScript?.rawCode ?? "// Script unavailable");
                        })()}
                      </pre>
                    </>
                  )}
                </>
              ) : (
                <p style={{ color: "var(--muted)" }}>
                  {busy
                    ? "Scanning browsers..."
                    : "Select a Service Worker from the table to inspect findings and deobfuscated code."}
                </p>
              )}
            </aside>
          </div>
        </>
      )}

      {activeTab === "quarantine" && (
        <div className="table-pane">
          <h2>Reversible Quarantine Backups</h2>
          {quarantine.length === 0 ? (
            <p style={{ color: "var(--muted)" }}>No quarantine backups stored yet.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Browser</th>
                  <th>Origin</th>
                  <th>Threat</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {quarantine.map((q) => (
                  <tr key={q.id}>
                    <td>{q.createdAt.slice(0, 19)}</td>
                    <td>{q.browserName}</td>
                    <td>{q.origin}</td>
                    <td>
                      <span className={`pill pill-${q.threatLevel}`}>{q.threatLevel}</span>
                    </td>
                    <td>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void sidecarApi
                            .restoreQuarantine(q.id)
                            .then((res) => {
                              setStatus(
                                res.success
                                  ? `Restored ${q.origin}`
                                  : `Restore failed: ${res.error}`
                              );
                              return runScan();
                            })
                            .catch((err) => setStatus(`Restore error: ${formatIpcError(err)}`))
                        }
                      >
                        {q.restoredAt ? "Restore Again" : "Restore"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {activeTab === "blocklist" && (
        <div className="table-pane">
          <h2>Tier-1 Blocked Origins</h2>
          <div className="notice">
            Tier-1 profile rules block cookies and site storage for listed origins so browsers
            cannot re-register their Service Workers. Click Unblock to restore site cookies &amp; SW
            registration.
          </div>
          {blocked.length === 0 ? (
            <p style={{ color: "var(--muted)" }}>No origins currently blocked.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Origin</th>
                  <th>Profiles</th>
                  <th>Reason</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {blocked.map((b) => (
                  <tr key={b.origin}>
                    <td>{b.origin}</td>
                    <td>{b.appliedProfiles.map((p) => p.browserName).join(", ")}</td>
                    <td>{b.reason ?? "—"}</td>
                    <td>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void sidecarApi
                            .unblockOrigin(b.origin)
                            .then(() => refreshAfterMutation([], `Unblocked ${b.origin}`))
                            .catch((err) => setStatus(`Unblock error: ${formatIpcError(err)}`))
                        }
                      >
                        Unblock
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {pendingDelete && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Confirm removal"
        >
          <div className="modal-card">
            <h2 style={{ marginTop: 0, color: "var(--critical)" }}>
              {pendingDelete.mode === "all"
                ? `Confirm Delete All (${pendingDelete.targets.length} Service Workers)`
                : `Confirm Removal (${pendingDelete.targets.length} Service Worker${
                    pendingDelete.targets.length === 1 ? "" : "s"
                  })`}
            </h2>
            <p>
              Targeted Service Workers will be backed up to reversible Quarantine before surgical
              removal. Close affected browser(s) first so profile databases are not locked.
            </p>
            <ul className="modal-list">
              {pendingDelete.targets.slice(0, 8).map((w) => (
                <li key={w.registration.id}>
                  <span className={`pill pill-${w.scan.threatLevel}`}>{w.scan.threatLevel}</span>{" "}
                  <strong>{w.registration.browserName}</strong> — {w.registration.scopeUrl}
                </li>
              ))}
              {pendingDelete.targets.length > 8 && (
                <li style={{ color: "var(--muted)" }}>
                  ... and {pendingDelete.targets.length - 8} more
                </li>
              )}
            </ul>
            {blockOnDelete && (
              <div className="notice">
                Tier-1 Re-Install Block is enabled: cookies &amp; site storage will be blocked for
                the removed web origin(s). You can unblock anytime in the Tier-1 Blocklist tab.
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 14 }}>
              <button type="button" onClick={() => setPendingDelete(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="danger"
                onClick={() => void executeConfirmedDelete()}
              >
                Confirm Removal
              </button>
            </div>
          </div>
        </div>
      )}

      <footer
        style={{
          padding: "8px 16px",
          background: "var(--panel)",
          borderTop: "1px solid var(--border)",
          color: sidecarError ? "#fca5a5" : "var(--muted)"
        }}
      >
        {status}
      </footer>
    </div>
  );
};
