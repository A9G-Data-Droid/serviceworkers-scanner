import {
  type AuditedServiceWorker,
  type AuditReport,
  type BlocklistRecord,
  type QuarantineEntry,
  type ScanOptions,
  ServiceWorkerAuditor,
  THREAT_LEVEL_ORDER
} from "@sw-auditor/core";
import { Box, Text, useApp, useInput } from "ink";
import type React from "react";
import { useEffect, useMemo, useState } from "react";
import { AuditTable, type GroupMode } from "./components/AuditTable.js";
import { ConfirmModal } from "./components/ConfirmModal.js";
import { InspectorPane } from "./components/InspectorPane.js";
import { QuarantineView } from "./components/QuarantineView.js";

type ThreatFilter = "ALL" | "HIGH+" | "MEDIUM+" | "UNEXTRACTED" | "CLEAN";
type ModalState =
  | null
  | { mode: "delete-selected"; targets: AuditedServiceWorker[] }
  | { mode: "delete-all"; targets: AuditedServiceWorker[] }
  | { mode: "block-origin"; origin: string; targets: AuditedServiceWorker[] };

export interface AppProps {
  initialReport?: AuditReport;
  scanOptions?: ScanOptions;
  auditor?: ServiceWorkerAuditor;
  initialBackgroundOnly?: boolean;
}

export const App: React.FC<AppProps> = ({
  initialReport,
  scanOptions,
  auditor: providedAuditor,
  initialBackgroundOnly = false
}) => {
  const { exit } = useApp();
  const auditor = useMemo(() => providedAuditor ?? new ServiceWorkerAuditor(), [providedAuditor]);

  const [report, setReport] = useState<AuditReport | null>(initialReport ?? null);
  const [loading, setLoading] = useState(!initialReport);
  const [statusMessage, setStatusMessage] = useState<string>(
    initialReport
      ? `Loaded ${initialReport.workers.length} Service Worker(s) across ${initialReport.profilesDiscovered.length} profile(s).`
      : "Scanning local browsers (read-only snapshot)..."
  );

  const [groupMode, setGroupMode] = useState<GroupMode>("threat");
  const [threatFilter, setThreatFilter] = useState<ThreatFilter>("ALL");
  const [backgroundOnly, setBackgroundOnly] = useState<boolean>(initialBackgroundOnly);
  const [cursorIndex, setCursorIndex] = useState(0);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [showCode, setShowCode] = useState(false);
  const [showDeobfuscated, setShowDeobfuscated] = useState(true);
  const [codeScrollOffset, setCodeScrollOffset] = useState(0);

  const [modal, setModal] = useState<ModalState>(null);
  const [blockAfterDelete, setBlockAfterDelete] = useState(true);
  const [modalBusy, setModalBusy] = useState(false);
  const [modalError, setModalError] = useState<string | undefined>();

  const [showQuarantineView, setShowQuarantineView] = useState(false);
  const [quarantineTab, setQuarantineTab] = useState<"quarantine" | "blocklist">("quarantine");
  const [quarantineCursor, setQuarantineCursor] = useState(0);
  const [quarantineEntries, setQuarantineEntries] = useState<QuarantineEntry[]>([]);
  const [blockedRecords, setBlockedRecords] = useState<BlocklistRecord[]>([]);

  const refreshScan = async () => {
    setLoading(true);
    setStatusMessage("Scanning local browser profiles (read-only snapshots)...");
    try {
      const next = await auditor.runAudit(scanOptions);
      setReport(next);
      setSelectedIds(new Set());
      setCursorIndex(0);
      setStatusMessage(
        `Scanned ${next.profilesDiscovered.length} profile(s) — found ${next.workers.length} Service Worker(s).`
      );
    } catch (err) {
      setStatusMessage(`Scan error: ${(err as Error).message}`);
    } finally {
      setLoading(false);
    }
  };

  const refreshQuarantineAndBlocklist = async () => {
    const [q, b] = await Promise.all([
      auditor.listQuarantine(),
      auditor.listBlocked({ blocklistPath: scanOptions?.blocklistPath })
    ]);
    setQuarantineEntries(q);
    setBlockedRecords(b);
  };

  useEffect(() => {
    if (!initialReport) {
      void refreshScan();
    }
    void refreshQuarantineAndBlocklist();
  }, []);

  const displayedWorkers = useMemo(() => {
    if (!report) return [];
    const filtered = report.workers.filter((w) => {
      if (backgroundOnly && !w.scan.runsInBackground) {
        return false;
      }
      if (threatFilter === "ALL") return true;
      if (threatFilter === "HIGH+") {
        return w.scan.threatLevel === "CRITICAL" || w.scan.threatLevel === "HIGH";
      }
      if (threatFilter === "MEDIUM+") {
        return (
          w.scan.threatLevel === "CRITICAL" ||
          w.scan.threatLevel === "HIGH" ||
          w.scan.threatLevel === "MEDIUM"
        );
      }
      if (threatFilter === "UNEXTRACTED") {
        return w.scan.threatLevel === "UNEXTRACTED";
      }
      return w.scan.threatLevel === "CLEAN" || w.scan.threatLevel === "LOW";
    });

    return [...filtered].sort((a, b) => {
      if (groupMode === "browser") {
        const bCmp = a.registration.browserName.localeCompare(b.registration.browserName);
        if (bCmp !== 0) return bCmp;
        const pCmp = a.registration.profileName.localeCompare(b.registration.profileName);
        if (pCmp !== 0) return pCmp;
      }
      const tlDiff =
        THREAT_LEVEL_ORDER[a.scan.threatLevel] - THREAT_LEVEL_ORDER[b.scan.threatLevel];
      if (tlDiff !== 0) return tlDiff;
      return b.scan.score - a.scan.score;
    });
  }, [report, threatFilter, backgroundOnly, groupMode]);

  const currentWorker = displayedWorkers[cursorIndex] ?? null;

  useEffect(() => {
    if (cursorIndex >= displayedWorkers.length && displayedWorkers.length > 0) {
      setCursorIndex(displayedWorkers.length - 1);
    }
    setCodeScrollOffset(0);
  }, [displayedWorkers.length, cursorIndex]);

  const executeModalAction = async () => {
    if (!modal || modalBusy) return;
    setModalBusy(true);
    setModalError(undefined);
    try {
      if (modal.mode === "delete-selected" || modal.mode === "delete-all") {
        const results = await auditor.removeWorkers(
          modal.targets,
          {
            blockAfterRemoval: blockAfterDelete,
            blocklistPath: scanOptions?.blocklistPath
          },
          report?.profilesDiscovered
        );
        const succeeded = results.filter((r) => r.success);
        const failed = results.filter((r) => !r.success);
        if (failed.length > 0) {
          setModalError(failed[0].error ?? "Some removals failed.");
          setModalBusy(false);
          return;
        }
        setModal(null);
        setModalBusy(false);
        await refreshQuarantineAndBlocklist();
        const affectedProfiles = Array.from(new Set(succeeded.map((r) => r.profileDir)));
        if (report) {
          const next = await auditor.refreshProfiles(report, affectedProfiles, scanOptions);
          setReport(next);
          setSelectedIds(new Set());
        } else {
          await refreshScan();
        }
        setStatusMessage(
          `Removed ${succeeded.length} Service Worker(s) safely (backed up to Quarantine${
            blockAfterDelete ? " + Tier-1 blocked" : ""
          }).`
        );
      } else if (modal.mode === "block-origin") {
        const profiles = report?.profilesDiscovered ?? [];
        const results = await auditor.blockOrigin(modal.origin, profiles, {
          reason: "Blocked interactively via TUI",
          blocklistPath: scanOptions?.blocklistPath
        });
        const failed = results.filter((r) => !r.success);
        if (failed.length > 0) {
          setModalError(failed[0].error ?? "Blocking failed.");
          setModalBusy(false);
          return;
        }
        setModal(null);
        setModalBusy(false);
        await refreshQuarantineAndBlocklist();
        if (report) {
          const next = await auditor.refreshProfiles(report, [], scanOptions);
          setReport(next);
        } else {
          await refreshScan();
        }
        setStatusMessage(`Tier-1 blocked ${modal.origin} across ${results.length} profile(s).`);
      }
    } catch (err) {
      setModalError((err as Error).message);
      setModalBusy(false);
    }
  };

  useInput((input, key) => {
    if (key.ctrl && input === "c") {
      exit();
      return;
    }

    // Modal handling
    if (modal) {
      if (key.escape || input === "n") {
        if (!modalBusy) {
          setModal(null);
          setModalError(undefined);
        }
        return;
      }
      if (input === "b" && modal.mode !== "block-origin") {
        setBlockAfterDelete((v) => !v);
        return;
      }
      if (input === "y" || key.return) {
        void executeModalAction();
      }
      return;
    }

    // Quarantine / Blocklist sub-view handling
    if (showQuarantineView) {
      if (key.escape || input === "q") {
        setShowQuarantineView(false);
        return;
      }
      if (key.tab) {
        setQuarantineTab((t) => (t === "quarantine" ? "blocklist" : "quarantine"));
        setQuarantineCursor(0);
        return;
      }
      const listLen =
        quarantineTab === "quarantine" ? quarantineEntries.length : blockedRecords.length;
      if (key.downArrow || input === "j") {
        setQuarantineCursor((c) => Math.min(Math.max(0, listLen - 1), c + 1));
        return;
      }
      if (key.upArrow || input === "k") {
        setQuarantineCursor((c) => Math.max(0, c - 1));
        return;
      }
      if (input === "r" && quarantineTab === "quarantine") {
        const entry = quarantineEntries[quarantineCursor];
        if (entry) {
          void auditor.restoreQuarantine(entry.id).then(async (res) => {
            setStatusMessage(
              res.success
                ? `Restored ${entry.origin} to ${entry.browserName}.`
                : `Restore blocked: ${res.error}`
            );
            await refreshQuarantineAndBlocklist();
            await refreshScan();
          });
        }
        return;
      }
      if (input === "u" && quarantineTab === "blocklist") {
        const rec = blockedRecords[quarantineCursor];
        if (rec && report) {
          void auditor
            .unblockOrigin(rec.origin, report.profilesDiscovered, {
              blocklistPath: scanOptions?.blocklistPath
            })
            .then(async (res) => {
              const failed = res.find((r) => !r.success);
              setStatusMessage(
                failed
                  ? `Unblock failed: ${failed.error}`
                  : `Unblocked ${rec.origin} across ${res.length} profile(s).`
              );
              await refreshQuarantineAndBlocklist();
              await refreshScan();
            });
        }
        return;
      }
      return;
    }

    // Main Table View keybindings
    if (key.downArrow || input === "j") {
      setCursorIndex((c) => Math.min(Math.max(0, displayedWorkers.length - 1), c + 1));
    } else if (key.upArrow || input === "k") {
      setCursorIndex((c) => Math.max(0, c - 1));
    } else if (input === " ") {
      if (currentWorker) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          if (next.has(currentWorker.registration.id)) {
            next.delete(currentWorker.registration.id);
          } else {
            next.add(currentWorker.registration.id);
          }
          return next;
        });
      }
    } else if (input === "g") {
      setGroupMode((m) => (m === "threat" ? "browser" : "threat"));
    } else if (input === "f") {
      setThreatFilter((f) =>
        f === "ALL"
          ? "HIGH+"
          : f === "HIGH+"
            ? "MEDIUM+"
            : f === "MEDIUM+"
              ? "UNEXTRACTED"
              : f === "UNEXTRACTED"
                ? "CLEAN"
                : "ALL"
      );
      setCursorIndex(0);
      setSelectedIds(new Set());
    } else if (input === "o") {
      setBackgroundOnly((v) => !v);
      setCursorIndex(0);
      setSelectedIds(new Set());
    } else if (input === "c" || key.return) {
      setShowCode((v) => !v);
    } else if (input === "v") {
      setShowDeobfuscated((v) => !v);
    } else if (input === "]") {
      setCodeScrollOffset((o) => o + 6);
    } else if (input === "[") {
      setCodeScrollOffset((o) => Math.max(0, o - 6));
    } else if (input === "d") {
      const targets =
        selectedIds.size > 0
          ? displayedWorkers.filter((w) => selectedIds.has(w.registration.id))
          : currentWorker
            ? [currentWorker]
            : [];
      if (targets.length > 0) {
        setModal({ mode: "delete-selected", targets });
      }
    } else if (input === "D") {
      if (report && report.workers.length > 0) {
        setModal({ mode: "delete-all", targets: report.workers });
      }
    } else if (input === "b") {
      if (currentWorker) {
        setModal({
          mode: "block-origin",
          origin: currentWorker.registration.origin,
          targets: [currentWorker]
        });
      }
    } else if (input === "q") {
      void refreshQuarantineAndBlocklist();
      setShowQuarantineView(true);
    } else if (input === "r") {
      void refreshScan();
    } else if (key.escape) {
      exit();
    }
  });

  const summary = report?.summary;

  return (
    <Box flexDirection="column" padding={1}>
      <Box justifyContent="space-between" borderStyle="round" borderColor="cyan" paddingX={1}>
        <Text bold color="cyan">
          SERVICE WORKER SECURITY AUDITOR (Zero-Browser-Trust Local TUI)
        </Text>
        <Text dimColor>
          Filter: {threatFilter}
          {backgroundOnly ? " + OFF-SITE" : ""} | Group: {groupMode}
        </Text>
      </Box>

      {summary && (
        <Box paddingX={1} marginY={0} gap={1} flexWrap="wrap">
          <Text>Total:{summary.totalWorkers}</Text>
          <Text color="red">CRIT:{summary.byThreatLevel.CRITICAL}</Text>
          <Text color="redBright">HIGH:{summary.byThreatLevel.HIGH}</Text>
          <Text color="yellow">MED:{summary.byThreatLevel.MEDIUM}</Text>
          <Text color="cyan">LOW:{summary.byThreatLevel.LOW}</Text>
          <Text color="magenta">UNEXT:{summary.byThreatLevel.UNEXTRACTED}</Text>
          <Text color="green">CLEAN:{summary.byThreatLevel.CLEAN}</Text>
          <Text color="yellowBright">Off-Site(BG): {summary.backgroundWorkersCount}</Text>
          <Text color="magenta">Blocked:{summary.blockedOriginsCount}</Text>
        </Box>
      )}

      {loading ? (
        <Box paddingY={1}>
          <Text color="yellow">{statusMessage}</Text>
        </Box>
      ) : modal ? (
        <ConfirmModal
          mode={modal.mode}
          targets={modal.targets}
          originToBlock={modal.mode === "block-origin" ? modal.origin : undefined}
          blockAfterDelete={blockAfterDelete}
          busy={modalBusy}
          errorMessage={modalError}
        />
      ) : showQuarantineView ? (
        <QuarantineView
          quarantine={quarantineEntries}
          blocked={blockedRecords}
          activeTab={quarantineTab}
          cursorIndex={quarantineCursor}
          statusMessage={statusMessage}
        />
      ) : (
        <Box flexDirection="column">
          <AuditTable
            workers={displayedWorkers}
            cursorIndex={cursorIndex}
            selectedIds={selectedIds}
            groupMode={groupMode}
          />
          <InspectorPane
            worker={currentWorker}
            showCode={showCode}
            showDeobfuscated={showDeobfuscated}
            codeScrollOffset={codeScrollOffset}
          />
        </Box>
      )}

      <Box marginTop={1} justifyContent="space-between" paddingX={1}>
        <Text color="yellow">{statusMessage}</Text>
      </Box>
      <Box paddingX={1}>
        <Text dimColor>
          Keys: ↑/↓ Move | Space Select | c Code/Findings | v Raw/Deobf | g Group | f Filter | o
          Off-Site Only | d Delete | D Delete All | b Block Origin | q Quarantine | r Rescan | Esc
          Quit
        </Text>
      </Box>
    </Box>
  );
};
