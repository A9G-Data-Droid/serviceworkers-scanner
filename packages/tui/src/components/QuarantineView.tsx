import type { BlocklistRecord, QuarantineEntry } from "@sw-auditor/core";
import { Box, Text } from "ink";
import type React from "react";

export interface QuarantineViewProps {
  quarantine: QuarantineEntry[];
  blocked: BlocklistRecord[];
  activeTab: "quarantine" | "blocklist";
  cursorIndex: number;
  statusMessage?: string;
}

const MAX_VISIBLE_ROWS = 12;

function getWindowRange(total: number, cursor: number): { start: number; end: number } {
  if (total <= MAX_VISIBLE_ROWS) return { start: 0, end: total };
  const half = Math.floor(MAX_VISIBLE_ROWS / 2);
  let start = Math.max(0, cursor - half);
  const end = Math.min(total, start + MAX_VISIBLE_ROWS);
  start = Math.max(0, end - MAX_VISIBLE_ROWS);
  return { start, end };
}

export const QuarantineView: React.FC<QuarantineViewProps> = ({
  quarantine,
  blocked,
  activeTab,
  cursorIndex,
  statusMessage
}) => {
  const total = activeTab === "quarantine" ? quarantine.length : blocked.length;
  const { start, end } = getWindowRange(total, cursorIndex);

  return (
    <Box flexDirection="column" borderStyle="single" borderColor="magenta" paddingX={1}>
      <Box justifyContent="space-between" marginBottom={1}>
        <Box>
          <Text
            bold
            inverse={activeTab === "quarantine"}
            color={activeTab === "quarantine" ? "cyan" : "gray"}
          >
            {" "}
            Quarantine Backups ({quarantine.length}){" "}
          </Text>
          <Text> </Text>
          <Text
            bold
            inverse={activeTab === "blocklist"}
            color={activeTab === "blocklist" ? "magenta" : "gray"}
          >
            {" "}
            Tier-1 Blocked Origins ({blocked.length}){" "}
          </Text>
        </Box>
        <Text dimColor>Tab: switch | r: restore | u: unblock | q/Esc: back</Text>
      </Box>

      {activeTab === "quarantine" ? (
        quarantine.length === 0 ? (
          <Text dimColor>No quarantined Service Workers yet.</Text>
        ) : (
          quarantine.slice(start, end).map((entry, offset) => {
            const idx = start + offset;
            return (
              <Text key={entry.id} inverse={idx === cursorIndex}>
                {entry.restoredAt ? "[RESTORED] " : "[BACKUP]   "}
                {entry.browserName} | {entry.origin} ({entry.threatLevel}, score {entry.score}) —{" "}
                {entry.createdAt.slice(0, 19)}
              </Text>
            );
          })
        )
      ) : blocked.length === 0 ? (
        <Text dimColor>No Tier-1 blocked origins configured.</Text>
      ) : (
        blocked.slice(start, end).map((rec, offset) => {
          const idx = start + offset;
          return (
            <Text key={rec.origin} inverse={idx === cursorIndex}>
              [BLOCKED] {rec.origin} — applied to {rec.appliedProfiles.length} profile(s)
              {rec.reason ? ` (${rec.reason})` : ""}
            </Text>
          );
        })
      )}

      {total > MAX_VISIBLE_ROWS && (
        <Box marginTop={1}>
          <Text dimColor>
            Showing {start + 1}-{end} of {total}
          </Text>
        </Box>
      )}

      {statusMessage && (
        <Box marginTop={1}>
          <Text color="yellow">{statusMessage}</Text>
        </Box>
      )}
    </Box>
  );
};
