import React from "react";
import { Box, Text } from "ink";
import type { BlocklistRecord, QuarantineEntry } from "@sw-auditor/core";

export interface QuarantineViewProps {
  quarantine: QuarantineEntry[];
  blocked: BlocklistRecord[];
  activeTab: "quarantine" | "blocklist";
  cursorIndex: number;
  statusMessage?: string;
}

export const QuarantineView: React.FC<QuarantineViewProps> = ({
  quarantine,
  blocked,
  activeTab,
  cursorIndex,
  statusMessage
}) => {
  return (
    <Box flexDirection="column" borderStyle="single" borderColor="magenta" paddingX={1}>
      <Box justifyContent="space-between" marginBottom={1}>
        <Box>
          <Text
            bold
            inverse={activeTab === "quarantine"}
            color={activeTab === "quarantine" ? "cyan" : "gray"}
          >
            {" "}Quarantine Backups ({quarantine.length}){" "}
          </Text>
          <Text>  </Text>
          <Text
            bold
            inverse={activeTab === "blocklist"}
            color={activeTab === "blocklist" ? "magenta" : "gray"}
          >
            {" "}Tier-1 Blocked Origins ({blocked.length}){" "}
          </Text>
        </Box>
        <Text dimColor>Tab: switch | r: restore | u: unblock | q/Esc: back</Text>
      </Box>

      {activeTab === "quarantine" ? (
        quarantine.length === 0 ? (
          <Text dimColor>No quarantined Service Workers yet.</Text>
        ) : (
          quarantine.slice(0, 12).map((entry, idx) => (
            <Text key={entry.id} inverse={idx === cursorIndex}>
              {entry.restoredAt ? "[RESTORED] " : "[BACKUP]   "}
              {entry.browserName} | {entry.origin} ({entry.threatLevel}, score {entry.score}) —{" "}
              {entry.createdAt.slice(0, 19)}
            </Text>
          ))
        )
      ) : blocked.length === 0 ? (
        <Text dimColor>No Tier-1 blocked origins configured.</Text>
      ) : (
        blocked.slice(0, 12).map((rec, idx) => (
          <Text key={rec.origin} inverse={idx === cursorIndex}>
            [BLOCKED] {rec.origin} — applied to {rec.appliedProfiles.length} profile(s)
            {rec.reason ? ` (${rec.reason})` : ""}
          </Text>
        ))
      )}

      {statusMessage && (
        <Box marginTop={1}>
          <Text color="yellow">{statusMessage}</Text>
        </Box>
      )}
    </Box>
  );
};
