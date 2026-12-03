// Playwright E2E tests for the passkey flows (PRD §9), run against a real
// iam binary with Playwright's virtual WebAuthn authenticator. See the
// passkey-e2e skill. Build the binary first (e2e/iam.ts).
import { defineConfig, devices } from "@playwright/test";
import { binary, iamEnv, issuer, serverLog } from "./e2e/iam";

export default defineConfig({
  testDir: "e2e",
  globalTeardown: "./e2e/teardown.ts",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: issuer,
    ignoreHTTPSErrors: true,
    trace: "retain-on-failure",
  },
  projects: [
    // Enrolls one admin per parallel worker through the CLI and the UI.
    { name: "setup", testMatch: /.*\.setup\.ts/, use: { ...devices["Desktop Chrome"] } },
    { name: "chromium", use: { ...devices["Desktop Chrome"] }, dependencies: ["setup"] },
    { name: "firefox", use: { ...devices["Desktop Firefox"] }, dependencies: ["setup"] },
    { name: "webkit", use: { ...devices["Desktop Safari"] }, dependencies: ["setup"] },
  ],
  webServer: {
    // iam's slog output goes to a file, not the test report.
    command: `"${binary}" serve 2>"${serverLog}"`,
    env: iamEnv,
    url: `${issuer}/readyz`,
    ignoreHTTPSErrors: true,
    reuseExistingServer: false,
    stdout: "ignore",
    stderr: "ignore",
    gracefulShutdown: { signal: "SIGTERM", timeout: 5000 },
  },
});
