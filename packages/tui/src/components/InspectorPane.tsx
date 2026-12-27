import type { AuditedServiceWorker } from "@sw-auditor/core";
import { Box, Text } from "ink";
import type React from "react";
import { threatColor } from "./AuditTable.js";

export interface InspectorPaneProps {
  worker: AuditedServiceWorker | null;
  showCode: boolean;
  showDeobfuscated: boolean;
  codeScrollOffset: number;
}

export const InspectorPane: React.FC<InspectorPaneProps> = ({
  worker,
  showCode,
  showDeobfuscated,
  codeScrollOffset
}) => {
  if (!worker) {
    return (
      <Box borderStyle="single" borderColor="gray" paddingX={1} paddingY={1}>
        <Text dimColor>Select a Service Worker to inspect findings and extracted code.</Text>
      </Box>
    );
  }

  const { registration, scan } = worker;
  const mainScript = registration.scripts[0];
  const codeText = mainScript
    ? showDeobfuscated && mainScript.deobfuscatedCode
      ? mainScript.deobfuscatedCode
      : mainScript.rawCode
    : "// Script payload not present on disk (UNEXTRACTED)";

  const codeLines = codeText.split(/\r?\n/);
  const visibleLines = codeLines.slice(codeScrollOffset, codeScrollOffset + 12);

  return (
    <Box
      flexDirection="column"
      borderStyle="single"
      borderColor={threatColor(scan.threatLevel)}
      paddingX={1}
    >
      <Box justifyContent="space-between">
        <Text bold color={threatColor(scan.threatLevel)}>
          INSPECTOR — {scan.threatLevel} (Score: {scan.score}/100)
        </Text>
        <Text dimColor>
          [
          {showCode
            ? "Code View (c: Findings, v: Raw/Deobf, [/]: Scroll)"
            : "Findings View (c: Code)"}
          ]
        </Text>
      </Box>

      {registration.extensionInfo && (
        <Text color="cyanBright">
          <Text bold>Extension:</Text> {registration.extensionInfo.name}
          {registration.extensionInfo.version ? ` (v${registration.extensionInfo.version})` : ""}
          {registration.extensionInfo.addonId ? ` [${registration.extensionInfo.addonId}]` : ""}
        </Text>
      )}
      <Text>
        <Text bold>Browser:</Text> {registration.browserName} ({registration.profileName}) |{" "}
        <Text bold>Origin:</Text> {registration.origin} | <Text bold>Tier-1 Block:</Text>{" "}
        {worker.isBlockedTier1 ? "ACTIVE" : "None"}
      </Text>
      <Text dimColor>
        Scope: {registration.scopeUrl} | Script: {registration.scriptUrl}
      </Text>

      {scan.runsInBackground && (
        <Text color="yellowBright">
          <Text bold>Runs Off-Site (Background Triggers):</Text>{" "}
          {scan.backgroundTriggers.join(", ")}
        </Text>
      )}

      {scan.benignFrameworks.length > 0 && (
        <Text color="cyan">
          Frameworks: {scan.benignFrameworks.join(", ")}
          {scan.benignDampingApplied ? " (benign damping applied)" : ""}
        </Text>
      )}

      {registration.extractionNotes.length > 0 && (
        <Box flexDirection="column" marginTop={0}>
          <Text color="magenta">Extraction notes: {registration.extractionNotes.join(" | ")}</Text>
        </Box>
      )}

      {!showCode ? (
        <Box flexDirection="column" marginTop={1}>
          <Text bold underline>
            Findings ({scan.findings.length})
          </Text>
          {scan.findings.length === 0 ? (
            <Text color="green">No security findings triggered for this Service Worker.</Text>
          ) : (
            scan.findings.slice(0, 6).map((f) => (
              <Box key={f.id} flexDirection="column" marginBottom={0}>
                <Text>
                  <Text
                    bold
                    color={f.severity === "CRITICAL" || f.severity === "HIGH" ? "red" : "yellow"}
                  >
                    [{f.severity}]
                  </Text>{" "}
                  <Text bold>{f.title}</Text>{" "}
                  <Text dimColor>
                    ({f.ruleId}, +{f.weight}pts, {f.analyzedStage ?? "raw"}
                    {f.location ? `, L${f.location.line}` : ""})
                  </Text>
                </Text>
                {f.snippet && <Text dimColor> ↳ {f.snippet.slice(0, 96)}</Text>}
              </Box>
            ))
          )}
          {scan.findings.length > 6 && (
            <Text dimColor>... and {scan.findings.length - 6} more finding(s).</Text>
          )}

          {(scan.indicatorsOfCompromise.ips.length > 0 ||
            scan.indicatorsOfCompromise.domains.length > 0) && (
            <Box marginTop={1}>
              <Text>
                <Text bold color="yellow">
                  IoCs:
                </Text>{" "}
                {scan.indicatorsOfCompromise.ips.length > 0
                  ? `IPs=[${scan.indicatorsOfCompromise.ips.slice(0, 4).join(", ")}] `
                  : ""}
                Domains=[{scan.indicatorsOfCompromise.domains.slice(0, 5).join(", ")}]
              </Text>
            </Box>
          )}
        </Box>
      ) : (
        <Box flexDirection="column" marginTop={1}>
          <Text bold>
            {mainScript ? mainScript.url : "No script"} —{" "}
            {showDeobfuscated && mainScript?.deobfuscatedCode ? "DEOBFUSCATED" : "RAW"} (Lines{" "}
            {codeScrollOffset + 1}-{Math.min(codeLines.length, codeScrollOffset + 12)} of{" "}
            {codeLines.length})
          </Text>
          {visibleLines.map((line, i) => (
            <Text key={i} wrap="truncate-end">
              <Text dimColor>{String(codeScrollOffset + i + 1).padStart(4, " ")} │ </Text>
              {line.slice(0, 100)}
            </Text>
          ))}
        </Box>
      )}
    </Box>
  );
};
