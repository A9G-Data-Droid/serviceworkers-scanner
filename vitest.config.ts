import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: [
      "packages/core/tests/**/*.test.ts",
      "packages/tui/tests/**/*.test.tsx",
      "packages/gui/tests/**/*.test.ts"
    ],
    environment: "node",
    testTimeout: 30000
  }
});
