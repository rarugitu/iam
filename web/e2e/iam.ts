// The iam instance the E2E tests run against (PRD §9). Only the PRD §8
// env vars, the CLI and the real UI are used: the binary has no test-only
// endpoints, flags or env vars.
//
// playwright.config.ts is loaded by the runner and again by every worker.
// The first load creates a run directory with a throwaway TLS cert and
// master key and records it in IAM_E2E_DIR; workers inherit that variable
// and reuse the directory, so the server, the CLI calls and the tests all
// share one database.
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

// The browser must use exactly this origin: it is the WebAuthn origin and
// its host is the RP ID (PRD §5.2). __Host- cookies need https.
export const issuer = "https://localhost:8443";
export const rpId = "localhost";

// A second iam for silent renewal in a hidden iframe (PRD §5.4, §8 same-site
// rule): its apps share the registrable domain example.test. Only the
// same-site project uses it; its Chromium maps both names to 127.0.0.1
// (playwright.config.ts). Same binary, separate database.
export const sameSiteIssuer = "https://iam.example.test:8444";
export const sameSiteApp = "https://app.example.test";

// Build first: npm --prefix web run build && CGO_ENABLED=0 go build -o bin/iam ./cmd/iam
export const binary = resolve(import.meta.dirname, "../../bin/iam");

export const authDir = resolve(import.meta.dirname, "../playwright/.auth");

// The server's slog JSON (audit witness included) for debugging a run.
export const serverLog = resolve(import.meta.dirname, "../playwright/iam.log");

function runDir(): string {
  const existing = process.env.IAM_E2E_DIR;
  if (existing) {
    return existing;
  }
  mkdirSync(dirname(serverLog), { recursive: true });
  const dir = mkdtempSync(join(tmpdir(), "iam-e2e-"));
  execFileSync(
    "openssl",
    [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
      "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,DNS:iam.example.test,IP:127.0.0.1",
      "-keyout", "key.pem", "-out", "cert.pem",
    ],
    { cwd: dir, stdio: "ignore" },
  );
  writeFileSync(join(dir, "master.key"), randomBytes(32).toString("base64") + "\n", { mode: 0o600 });
  process.env.IAM_E2E_DIR = dir;
  return dir;
}

const dir = runDir();

export const iamEnv: Record<string, string> = {
  IAM_ISSUER: issuer,
  IAM_LISTEN: "127.0.0.1:8443",
  IAM_DB: join(dir, "iam.db"),
  IAM_MASTER_KEY_FILE: join(dir, "master.key"),
  IAM_TLS_CERT: join(dir, "cert.pem"),
  IAM_TLS_KEY: join(dir, "key.pem"),
};

export const sameSiteEnv: Record<string, string> = {
  ...iamEnv,
  IAM_ISSUER: sameSiteIssuer,
  IAM_LISTEN: "127.0.0.1:8444",
  IAM_DB: join(dir, "same-site.db"),
};

export const sameSiteLog = resolve(import.meta.dirname, "../playwright/iam-same-site.log");

// A third iam with exactly one admin, for the last-admin rule (PRD §5.1):
// the main instance has one admin per worker, so none of them is ever the
// last. Only the solo project uses it. Same binary, separate database.
// Cookies ignore the port, so its tests never visit the main issuer.
export const soloIssuer = "https://localhost:8445";

export const soloEnv: Record<string, string> = {
  ...iamEnv,
  IAM_ISSUER: soloIssuer,
  IAM_LISTEN: "127.0.0.1:8445",
  IAM_DB: join(dir, "solo.db"),
};

export const soloLog = resolve(import.meta.dirname, "../playwright/iam-solo.log");

// cli runs an iam CLI command against the test database while the server
// is running (PRD §8) and returns its stdout. env picks the instance.
export function cli(...args: string[]): string {
  return cliWith(iamEnv, ...args);
}

export function cliWith(env: Record<string, string>, ...args: string[]): string {
  return execFileSync(binary, args, {
    env: { PATH: process.env.PATH ?? "", ...env },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

// enrollLink turns the CLI's printed link into a path for page.goto. The
// token travels only in the fragment (PRD §5.2).
export function enrollLink(stdout: string, origin = issuer): string {
  const link = stdout.trim();
  const prefix = `${origin}/enroll#`;
  if (!link.startsWith(prefix) || link.length === prefix.length) {
    throw new Error("the CLI did not print an enrollment link");
  }
  return link.slice(origin.length);
}

// createUser runs `iam admin create <username>` and returns the
// enrollment link path. In M1 the CLI is the only way to create users;
// from M2 non-admin users come from the admin API with an admin session.
export function createUser(username: string): string {
  return enrollLink(cli("admin", "create", username));
}

// reenroll runs `iam admin reenroll <username>` and returns the link path.
export function reenroll(username: string): string {
  return enrollLink(cli("admin", "reenroll", username));
}
