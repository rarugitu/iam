// Playwright E2E tests for the passkey flows (PRD §9), run against a real
// iam binary with Playwright's virtual WebAuthn authenticator. See the
// passkey-e2e skill. Build the binary first (e2e/iam.ts).
import { defineConfig, devices } from "@playwright/test";
import {
  binary,
  iamEnv,
  issuer,
  sameSiteEnv,
  sameSiteIssuer,
  sameSiteLog,
  serverLog,
  soloEnv,
  soloIssuer,
  soloLog,
} from "./e2e/iam";

// Tests tagged @same-site need the second iam (e2e/iam.ts) and run only in
// the same-site project; tests tagged @solo need the single-admin iam and
// run only in the solo project; tests tagged @narrow check phone widths and
// run only in the narrow project.
const sameSite = /@same-site/;
const solo = /@solo/;
const narrow = /@narrow/;
const others = [sameSite, solo, narrow];

// Chromium refuses to register a service worker (NAV §5.10) from a server
// whose certificate it doesn't trust, even with ignoreHTTPSErrors. The
// test server's certificate is a throwaway self-signed one, so Chromium
// ignores certificate errors, and every Chromium project runs with the
// worker active, as browsers in production do. Firefox and WebKit
// register it as they are.
const chrome = { ...devices["Desktop Chrome"], launchOptions: { args: ["--ignore-certificate-errors"] } };

export default defineConfig({
  testDir: "e2e",
  globalTeardown: "./e2e/teardown.ts",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: issuer,
    ignoreHTTPSErrors: true,
    // The page language follows the browser's (LANG §5.1): English specs
    // select by English text, so every project pins it. Polish specs
    // switch with test.use({ locale: "pl-PL" }).
    locale: "en-US",
    trace: "retain-on-failure",
  },
  projects: [
    // Enrolls one admin per parallel worker through the CLI and the UI.
    { name: "setup", testMatch: /.*\.setup\.ts/, use: chrome },
    { name: "chromium", use: chrome, dependencies: ["setup"], grepInvert: others },
    { name: "firefox", use: { ...devices["Desktop Firefox"] }, dependencies: ["setup"], grepInvert: others },
    { name: "webkit", use: { ...devices["Desktop Safari"] }, dependencies: ["setup"], grepInvert: others },
    // Silent renewal in a hidden iframe (PRD §5.4, §8): iam and the app
    // share the registrable domain example.test, so the SameSite=Lax
    // session cookie reaches the iframe. Chromium only: the resolver rule
    // maps both names to this machine. Enrolls its own admin. The routed
    // app page counts as a public address and iam as loopback, so Chromium's
    // Local Network Access check would block the iframe; in production both
    // are public, so the check is off here.
    {
      name: "same-site",
      grep: sameSite,
      use: {
        ...devices["Desktop Chrome"],
        baseURL: sameSiteIssuer,
        launchOptions: {
          args: [
            ...chrome.launchOptions.args,
            "--host-resolver-rules=MAP iam.example.test 127.0.0.1, MAP app.example.test 127.0.0.1",
            "--disable-features=LocalNetworkAccessChecks",
          ],
        },
      },
    },
    // The last-admin rule (PRD §5.1) needs an iam with exactly one admin.
    { name: "solo", grep: solo, use: { ...chrome, baseURL: soloIssuer } },
    // Phone widths (NAV §5.6, §8): every page at 320 and 390 px. Width
    // checks only: Chromium, no device or user-agent emulation.
    {
      name: "narrow",
      grep: narrow,
      use: { ...chrome, viewport: { width: 320, height: 720 } },
      dependencies: ["setup"],
    },
  ],
  // iam's slog output goes to a file, not the test report.
  webServer: [
    { env: iamEnv, url: `${issuer}/readyz`, log: serverLog },
    // Node cannot resolve iam.example.test; /readyz ignores the host.
    { env: sameSiteEnv, url: "https://127.0.0.1:8444/readyz", log: sameSiteLog },
    { env: soloEnv, url: `${soloIssuer}/readyz`, log: soloLog },
  ].map(({ env, url, log }) => ({
    command: `"${binary}" serve 2>"${log}"`,
    env,
    url,
    ignoreHTTPSErrors: true,
    reuseExistingServer: false,
    stdout: "ignore" as const,
    stderr: "ignore" as const,
    gracefulShutdown: { signal: "SIGTERM" as const, timeout: 5000 },
  })),
});
