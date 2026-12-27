import type { AuditedServiceWorker, ThreatLevel } from "@sw-auditor/core";
import { Box, Text } from "ink";
import type React from "react";

export type GroupMode = "threat" | "browser";

export function threatColor(level: ThreatLevel): string {
  switch (level) {
    case "CRITICAL":
      return "red";
    case "HIGH":
      return "redBright";
    case "MEDIUM":
      return "yellow";
    case "LOW":
      return "cyan";
    case "UNEXTRACTED":
      return "magenta";
    case "CLEAN":
      return "green";
  }
}

function padRight(str: string, width: number): string {
  if (str.length >= width) return `${str.slice(0, width - 1)}…`;
  return str + " ".repeat(width - str.length);
}

export interface AuditTableProps {
  workers: AuditedServiceWorker[];
  cursorIndex: number;
  selectedIds: Set<string>;
  groupMode: GroupMode;
  maxRows?: number;
}

export const AuditTable: React.FC<AuditTableProps> = ({
  workers,
  cursorIndex,
  selectedIds,
  groupMode,
  maxRows = 14
}) => {
  if (workers.length === 0) {
    return (
      <Box flexDirection="column" paddingY={1} paddingX={1} borderStyle="single" borderColor="gray">
        <Text color="green">No Service Workers match the current filter.</Text>
      </Box>
    );
  }

  // Sliding window centered around cursorIndex
  const half = Math.floor(maxRows / 2);
  let start = Math.max(0, cursorIndex - half);
  const end = Math.min(workers.length, start + maxRows);
  start = Math.max(0, end - maxRows);
  const visible = workers.slice(start, end);

  let lastGroupKey = "";

  return (
    <Box flexDirection="column" borderStyle="single" borderColor="gray" paddingX={1}>
      <Box>
        <Text bold color="white">
          {
            "SEL THREAT      SCR BG  BROWSER          ORIGIN / SCOPE                     SCRIPTS BLOCK"
          }
        </Text>
      </Box>
      <Text dimColor>{"─".repeat(90)}</Text>

      {visible.map((worker, offset) => {
        const idx = start + offset;
        const isCursor = idx === cursorIndex;
        const isSelected = selectedIds.has(worker.registration.id);
        const groupKey =
          groupMode === "threat"
            ? worker.scan.threatLevel
            : `${worker.registration.browserName} (${worker.registration.profileName})`;

        const showGroupHeader = groupKey !== lastGroupKey;
        lastGroupKey = groupKey;

        const threatLabel = padRight(worker.scan.threatLevel, 11);
        const scoreLabel = String(worker.scan.score).padStart(3, " ");
        const browserLabel = padRight(`${worker.registration.browserName}`, 16);
        const displayOrigin = worker.registration.extensionInfo
          ? `[EXT] ${worker.registration.extensionInfo.name} (${worker.registration.extensionInfo.id.slice(0, 8)}…)`
          : worker.registration.scopeUrl || worker.registration.origin;
        const originLabel = padRight(displayOrigin, 34);
        const bgLabel = worker.scan.runsInBackground ? "BG " : "-  ";
        const scriptsLabel = padRight(
          `${worker.registration.scripts.length} (${worker.scan.findings.length}f)`,
          8
        );
        const blockLabel = worker.isBlockedTier1 ? "TIER1" : "-";

        return (
          <Box key={worker.registration.id} flexDirection="column">
            {showGroupHeader && (
              <Box marginTop={offset === 0 ? 0 : 1}>
                <Text
                  bold
                  color={
                    groupMode === "threat" ? threatColor(worker.scan.threatLevel) : "blueBright"
                  }
                >
                  ▸ {groupKey}
                </Text>
              </Box>
            )}
            <Box>
              <Text inverse={isCursor} color={isCursor ? "white" : undefined}>
                {isSelected ? "[x] " : "[ ] "}
              </Text>
              <Text inverse={isCursor} bold color={threatColor(worker.scan.threatLevel)}>
                {threatLabel}
              </Text>
              <Text inverse={isCursor}> {scoreLabel} </Text>
              <Text
                inverse={isCursor}
                bold={worker.scan.runsInBackground}
                color={worker.scan.runsInBackground ? "yellowBright" : "gray"}
              >
                {bgLabel}
              </Text>
              <Text inverse={isCursor} color="cyan">
                {browserLabel}
              </Text>
              <Text inverse={isCursor}> {originLabel} </Text>
              <Text inverse={isCursor} dimColor={!isCursor}>
                {scriptsLabel}
              </Text>
              <Text inverse={isCursor} color={worker.isBlockedTier1 ? "magenta" : "gray"}>
                {" "}
                {blockLabel}
              </Text>
            </Box>
          </Box>
        );
      })}

      <Box marginTop={1} justifyContent="space-between">
        <Text dimColor>
          Showing {start + 1}-{end} of {workers.length} workers | Selected: {selectedIds.size}
        </Text>
        <Text dimColor>Grouped by: {groupMode === "threat" ? "Threat Level" : "Browser"}</Text>
      </Box>
    </Box>
  );
};
