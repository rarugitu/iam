// Orphan passkeys after a refused add (PRD §5.2, M4.R5). Ceremonies live
// in iam's memory, so a restart between the page's prefetch and the click
// loses the one the browser's ceremony cookie names: the device then makes
// a passkey that iam refuses (400). The page tells the device to drop it
// with PublicKeyCredential.signalUnknownCredential, where the browser has
// it. The tests swap the ceremony cookie for one iam never issued, which is
// what a restarted iam sees, and record the call in place of the browser's
// own (Playwright's authenticator is a JavaScript shim that doesn't
// implement it).
import { randomBytes } from "node:crypto";
import type { BrowserContext, Page } from "@playwright/test";
import { expect, sessionCookie, test, uniqueName, routed } from "./fixtures";
import { createUser, rpId } from "./iam";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

const ceremonyCookie = "__Host-iam_ceremony";
const startAgain = "The passkey request expired. Please try again.";

type Signal = { rpId: string; credentialId: string };

// recordSignals replaces signalUnknownCredential in every page of context
// with a recorder, or with supported false removes it, as in a browser
// without the Signal API. Calls go to sessionStorage, which keeps them
// across the tab's navigations (a 401 sends the page to /login).
async function recordSignals(context: BrowserContext, supported = true) {
  await context.addInitScript((supported) => {
    if (supported) {
      Object.defineProperty(PublicKeyCredential, "signalUnknownCredential", {
        configurable: true,
        writable: true,
        value: (options: unknown) => {
          const calls = JSON.parse(sessionStorage.getItem("signals") ?? "[]") as unknown[];
          sessionStorage.setItem("signals", JSON.stringify([...calls, options]));
          return Promise.resolve();
        },
      });
    } else {
      delete (PublicKeyCredential as unknown as Record<string, unknown>).signalUnknownCredential;
    }
  }, supported);
}

// signals returns the calls so far. The page makes the call before it
// shows the error, so once the error is visible there is nothing in flight.
const signals = (page: Page) =>
  page.evaluate(() => JSON.parse(sessionStorage.getItem("signals") ?? "[]") as Signal[]);

// prefetched resolves once the page has fetched its ceremony from path.
const prefetched = (page: Page, path: string) =>
  page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === path && r.ok());

// forgetCeremony makes iam forget the browser's ceremony, as a restart
// does: the cookie now names one iam never started.
async function forgetCeremony(context: BrowserContext) {
  const [cookie] = (await context.cookies()).filter((c) => c.name === ceremonyCookie);
  expect(cookie, "the prefetch set the ceremony cookie").toBeDefined();
  await context.addCookies([{ ...cookie!, value: randomBytes(32).toString("base64url") }]);
}

// sent returns the credential ID the page posts to path next.
async function sent(page: Page, path: string): Promise<string> {
  const req = await page.waitForRequest((r) => r.method() === "POST" && new URL(r.url()).pathname === path);
  return (req.postDataJSON() as { credential: { id: string } }).credential.id;
}

// enroll creates a user, registers their passkey through the link page
// (ends signed in), and removes it from the device, so the next one
// counts as another device (excludeCredentials would refuse the same one).
async function enroll(page: Page) {
  await page.goto(createUser(uniqueName("orphan")));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  const [first] = await page.context().credentials.get();
  await page.context().credentials.delete(first!.id);
}

test("My passkeys tells the device to drop a passkey iam refused", async ({ page, context }) => {
  await recordSignals(context);
  await enroll(page);
  const ready = prefetched(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await ready;
  await forgetCeremony(context);

  const refused = sent(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  const id = await refused;
  await expect(page.getByRole("alert")).toHaveText(startAgain);
  expect(await context.credentials.get({ id }), "the device made the passkey").toHaveLength(1);
  expect(await signals(page)).toEqual([{ rpId, credentialId: id }]);

  // The next attempt (a new ceremony) is stored and signals nothing.
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
  await expect(page.getByRole("listitem")).toHaveCount(2);
  expect(await signals(page)).toHaveLength(1);
});

test("the enrollment page tells the device to drop a passkey iam refused", async ({ page, context }) => {
  await recordSignals(context);
  const ready = prefetched(page, "/api/enroll/begin");
  await page.goto(createUser(uniqueName("orphan")));
  await ready;
  await forgetCeremony(context);

  const refused = sent(page, "/api/enroll/finish");
  await page.getByRole("button", { name: "Create a passkey" }).click();
  const id = await refused;
  await expect(page.getByRole("alert")).toHaveText(startAgain);
  expect(await context.credentials.get({ id }), "the device made the passkey").toHaveLength(1);
  expect(await signals(page)).toEqual([{ rpId, credentialId: id }]);

  // The link stays usable.
  await context.credentials.delete(id);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  expect(await signals(page)).toHaveLength(1);
});

// Signed out between prefetch and click (sessions ended, say): finish
// answers 401 before storing anything, and the page goes to the login page.
test("an add refused because the session ended drops the passkey", async ({ page, context }) => {
  await recordSignals(context);
  await enroll(page);
  const ready = prefetched(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await ready;
  await context.clearCookies({ name: sessionCookie });

  const refused = sent(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  const id = await refused;
  await expect(page).toHaveURL(/\/login$/);
  expect(await signals(page)).toEqual([{ rpId, credentialId: id }]);
});

// A 409 can mean iam has the credential ID, and a 5xx or a lost response
// may come after it stored it: dropping a passkey iam knows would lock the
// user out, so none of these signal. The answers are faked; the page
// can't tell.
for (const [what, answer] of [
  ["409", { status: 409, body: { error: "passkey_exists" } }],
  ["500", { status: 500, body: { error: "internal" } }],
  ["network error", undefined],
] as const) {
  test(`a ${what} from finish doesn't drop the passkey`, async ({ page, context }) => {
    await recordSignals(context);
    await enroll(page);
    await page.route("**/api/passkeys/finish", (route) =>
      answer
        ? route.fulfill({ status: answer.status, contentType: "application/json", body: JSON.stringify(answer.body) })
        : route.abort(),
    );
    const ready = prefetched(page, "/api/passkeys/begin");
    await page.goto("/passkeys");
    await ready;

    await page.getByRole("button", { name: "Add a passkey" }).click();
    await expect(page.getByRole("alert")).not.toBeEmpty();
    expect(await signals(page)).toEqual([]);
  });
}

// Without the Signal API (older browsers) the refusal still shows its
// message, and the page throws nothing.
test("a refused add without signalUnknownCredential still shows the error", async ({ page, context }) => {
  await recordSignals(context, false);
  const errors: Error[] = [];
  page.on("pageerror", (e) => errors.push(e));
  await enroll(page);
  const ready = prefetched(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await ready;
  expect(await page.evaluate(() => "signalUnknownCredential" in PublicKeyCredential)).toBe(false);
  await forgetCeremony(context);

  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText(startAgain);
  expect(errors).toEqual([]);
});
