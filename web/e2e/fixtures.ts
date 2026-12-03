// Shared fixtures for the passkey E2E tests (PRD §9).
import { test as base, expect, type Browser, type BrowserContext, type Cookie } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { authDir, issuer } from "./iam";

export { expect };

// A passkey held by the virtual authenticator, private key included.
export type Credential = Awaited<ReturnType<BrowserContext["credentials"]["get"]>>[number];

export const sessionCookie = "__Host-iam_session";

// adminFile is the captured passkey of the admin that auth.setup.ts
// enrolled for this parallel slot. parallelIndex, not workerIndex: a worker
// restarted after a failure gets a new workerIndex but keeps its slot.
export function adminFile(parallelIndex: number): string {
  return join(authDir, `admin-${parallelIndex}.json`);
}

// uniqueName returns a username that no other test or run uses
// (PRD §5.1: [a-z0-9._-]{1,64}).
export function uniqueName(prefix: string): string {
  return `${prefix}-${randomBytes(4).toString("hex")}`;
}

// freshContext is a second browser or device: no cookies, and an
// installed virtual authenticator with no passkeys.
export async function freshContext(browser: Browser): Promise<BrowserContext> {
  const context = await browser.newContext({ baseURL: issuer, ignoreHTTPSErrors: true });
  await context.credentials.install();
  return context;
}

// session returns the iam session cookie, if the context has one.
export async function session(context: BrowserContext): Promise<Cookie | undefined> {
  return (await context.cookies(issuer)).find((c) => c.name === sessionCookie);
}

export const test = base.extend<{ admin: Credential }>({
  // Every test context gets the virtual authenticator before its first
  // page touches navigator.credentials.
  context: async ({ context }, use) => {
    await context.credentials.install();
    await use(context);
  },

  // admin seeds this slot's admin passkey into the context. Teardown writes
  // the authenticator's signature counter back, so the next test continues
  // from it and iam logs no decreasing counter (PRD §5.2).
  admin: async ({ context }, use, testInfo) => {
    const file = adminFile(testInfo.parallelIndex);
    const saved = JSON.parse(readFileSync(file, "utf8")) as Credential;
    await context.credentials.create(saved.rpId, saved);
    await use(saved);
    const [now] = await context.credentials.get({ id: saved.id });
    if (now) {
      writeFileSync(file, JSON.stringify(now));
    }
  },
});
