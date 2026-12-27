import React from "react";
import { Box, Text } from "ink";
import type { AuditedServiceWorker } from "@sw-auditor/core";

export interface ConfirmModalProps {
  mode: "delete-selected" | "delete-all" | "block-origin";
  targets: AuditedServiceWorker[];
  originToBlock?: string;
  blockAfterDelete: boolean;
  busy: boolean;
  errorMessage?: string;
}

export const ConfirmModal: React.FC<ConfirmModalProps> = ({
  mode,
  targets,
  originToBlock,
  blockAfterDelete,
  busy,
  errorMessage
}) => {
  const title =
    mode === "delete-all"
      ? `CONFIRM DELETE ALL (${targets.length} Service Worker${targets.length === 1 ? "" : "s"})`
      : mode === "delete-selected"
        ? `CONFIRM REMOVAL (${targets.length} Service Worker${targets.length === 1 ? "" : "s"})`
        : `CONFIRM TIER-1 RE-INSTALL BLOCK`;

  return (
    <Box
      flexDirection="column"
      borderStyle="double"
      borderColor="red"
      paddingX={2}
      paddingY={1}
    >
      <Text bold color="red">
        {title}
      </Text>

      {mode !== "block-origin" ? (
        <Box flexDirection="column" marginTop={1}>
          <Text>
            All targeted Service Workers will be backed up to Quarantine before surgical removal.
            Target browser(s) must be closed so profile databases are not locked.
          </Text>
          <Box flexDirection="column" marginY={1}>
            {targets.slice(0, 6).map((w) => (
              <Text key={w.registration.id}>
                • [{w.scan.threatLevel}] {w.registration.browserName} — {w.registration.scopeUrl}
              </Text>
            ))}
            {targets.length > 6 && (
              <Text dimColor>  ... and {targets.length - 6} more</Text>
            )}
          </Box>
          <Text color={blockAfterDelete ? "magenta" : "gray"}>
            [{blockAfterDelete ? "x" : " "}] Also apply Tier-1 Re-Install Block (press 'b' to toggle)
          </Text>
          {blockAfterDelete && (
            <Text color="yellow" dimColor>
              Note: Tier-1 blocking denies cookies & site storage for blocked origins (one-click unblock available).
            </Text>
          )}
        </Box>
      ) : (
        <Box flexDirection="column" marginTop={1}>
          <Text>
            Apply Tier-1 profile-level block for origin: <Text bold>{originToBlock}</Text>
          </Text>
          <Text color="yellow">
            Disclosure: Tier-1 blocking sets a profile cookie/storage deny rule in Chromium Preferences
            and/or Firefox permissions.sqlite, which blocks both Service Worker registration and cookies
            for this origin. You can unblock at any time from the Quarantine/Blocklist view ('q').
          </Text>
        </Box>
      )}

      {errorMessage && (
        <Box marginTop={1}>
          <Text color="redBright">Error: {errorMessage}</Text>
        </Box>
      )}

      <Box marginTop={1}>
        {busy ? (
          <Text color="yellow">Executing safely...</Text>
        ) : (
          <Text bold>
            Press <Text color="green">y</Text> / <Text color="green">Enter</Text> to confirm, or{" "}
            <Text color="red">n</Text> / <Text color="red">Esc</Text> to cancel.
          </Text>
        )}
      </Box>
    </Box>
  );
};
