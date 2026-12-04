// Usernameless passkey login (PRD §5.2) and the session cookie (PRD §5.3).
import { codeFlow, expect, registerApp, session, sessionCookie, signIn, test, uniqueName } from "./fixtures";
import { createUser, rpId } from "./iam";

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
  const client = await registerApp(page.request);
  await context.clearCookies();
  await codeFlow(page, client, { login: true });
  expect(await session(context)).toBeDefined();
  await codeFlow(page, client, { login: true, extra: { prompt: "login" } });
  expect(await session(context)).toBeDefined();
});
