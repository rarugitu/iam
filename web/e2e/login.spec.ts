// Usernameless passkey login (PRD §5.2) and the session cookie (PRD §5.3).
import type { Page } from "@playwright/test";
import { expect, session, sessionCookie, test, uniqueName } from "./fixtures";
import { createUser, rpId } from "./iam";

async function signIn(page: Page) {
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Signed in" })).toBeVisible();
}

test("usernameless login with a registered passkey", async ({ page, context, admin }) => {
  expect(admin.rpId).toBe(rpId);
  await page.goto("/");
  await expect(page).toHaveURL("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(await session(context)).toBeUndefined();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Signed in" })).toBeVisible();
  expect(await session(context)).toBeDefined();
});

test("the session cookie is __Host-, HttpOnly, Secure, Lax and host-only", async ({ page, context, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const cookie = await session(context);
  expect(cookie).toMatchObject({
    name: sessionCookie,
    domain: "localhost", // host-only: a Domain attribute would show as ".localhost"
    path: "/",
    httpOnly: true,
    secure: true,
    sameSite: "Lax",
  });
  // Not readable from page scripts.
  expect(await page.evaluate(() => document.cookie)).not.toContain(sessionCookie);
});

test("every login issues a new session ID", async ({ page, context, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const first = await session(context);
  await signIn(page);
  const second = await session(context);
  expect(first?.value).toBeTruthy();
  expect(second?.value).toBeTruthy();
  expect(second?.value).not.toBe(first?.value);
});

test("no passkey on this device: an announced error and no session", async ({ page, context }) => {
  expect(await context.credentials.get()).toHaveLength(0);
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("The passkey request was cancelled or timed out. Please try again.");
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeEnabled();
  expect(await session(context)).toBeUndefined();
});

test("a decreasing signature counter is logged, not blocked", async ({ page, context }) => {
  // Its own user, so the admin passkey's saved counter stays in step.
  const username = uniqueName("counter");
  await page.goto(createUser(username));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  await signIn(page);
  await signIn(page);
  const [cred] = await context.credentials.get();
  expect(cred?.signCount).toBeGreaterThanOrEqual(2);

  // Restore the passkey with a counter behind what iam has stored.
  await context.credentials.delete(cred!.id);
  await context.credentials.create(cred!.rpId, { ...cred!, signCount: 0 });
  await context.clearCookies();
  await signIn(page);
  expect(await session(context)).toBeDefined();
});

// /authorize sends a browser that must sign in to /login?request=<id>; the
// login page signs in and follows the server's redirect back to the app
// with a code, state and iss. prompt=login asks again and doesn't loop
// (PRD §5.3, §5.4).
test("the login page resumes the authorization request", async ({ page, context, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = uniqueName("app");
  const callback = "http://127.0.0.1:9/cb"; // loopback: any port matches (PRD §5.4)
  const status = await page.evaluate(async ({ client, callback }) => {
    const json = { method: "POST", headers: { "Content-Type": "application/json" } };
    const a = await fetch("/api/admin/clients", { ...json, body: JSON.stringify({ client_id: client }) });
    const b = await fetch(`/api/admin/clients/${client}/redirect_uris`, { ...json, body: JSON.stringify({ uri: callback }) });
    return [a.status, b.status];
  }, { client, callback });
  expect(status).toEqual([201, 204]);
  // The app is not running: answer its callback here.
  await page.route("http://127.0.0.1:9/cb**", (route) => route.fulfill({ body: "app" }));
  const authorize = (extra: Record<string, string>) =>
    "/authorize?" +
    new URLSearchParams({
      client_id: client,
      redirect_uri: callback,
      response_type: "code",
      scope: "openid",
      state: "st-e2e",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGcSjtSFWh",
      code_challenge_method: "S256",
      ...extra,
    }).toString();

  for (const extra of [{}, { prompt: "login" }]) {
    if (!("prompt" in extra)) {
      await context.clearCookies();
    }
    await page.goto(authorize(extra));
    await expect(page).toHaveURL(/\/login\?request=[\w-]{43}$/);
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await page.waitForURL((url) => url.origin === "http://127.0.0.1:9");
    const params = new URL(page.url()).searchParams;
    expect(params.get("code")).toMatch(/^[\w-]{43}$/);
    expect(params.get("state")).toBe("st-e2e");
    expect(params.get("iss")).toBe("https://localhost:8443");
    expect(await session(context)).toBeDefined();
  }
});
