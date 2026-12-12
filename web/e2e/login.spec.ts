// Usernameless passkey login (PRD §5.2) and the session cookie (PRD §5.3).
import {
  appRedirect,
  appSignIn,
  authorizeURL,
  callback,
  codeFlow,
  exchange,
  expect,
  freshContext,
  hold,
  logLines,
  pkce,
  registerApp,
  replay,
  session,
  sessionCookie,
  signIn,
  test,
  uniqueName,
  routed,
} from "./fixtures";
import { createUser, issuer, rpId } from "./iam";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

test("usernameless login with a registered passkey", async ({ page, context, admin }) => {
  expect(admin.rpId).toBe(rpId);
  await page.goto("/");
  await expect(page).toHaveURL("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(await session(context)).toBeUndefined();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  // A direct sign-in goes home (NAV §5.1).
  await expect(page).toHaveURL("/passkeys");
  await expect(page.getByRole("heading", { name: "My passkeys", level: 1 })).toBeVisible();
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

// Signing in while the browser presents a session (an app's prompt=login;
// iam's own login page sends a signed-in user home, NAV §5.1) issues a new
// ID and ends the old session: no session fixation (PRD §5.3).
test("every login issues a new session ID", async ({ page, context, admin, browser }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const first = await session(context);
  const client = await registerApp(page.request);
  await codeFlow(page, client, { login: true, extra: { prompt: "login" } });
  const second = await session(context);
  expect(first?.value).toBeTruthy();
  expect(second?.value).toBeTruthy();
  expect(second?.value).not.toBe(first?.value);
  expect(await replay(browser, first!)).toBe(401);
});

test("no passkey on this device: an announced error and no session", async ({ page, context }) => {
  expect(await context.credentials.get()).toHaveLength(0);
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("The passkey request was cancelled or timed out. Please try again.");
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeEnabled();
  expect(await session(context)).toBeUndefined();
});

const cloneWarning = "passkey sign counter did not increase; possible cloned authenticator";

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

  // iam's user handle is the user's sub (PRD §5.1).
  const sub = Buffer.from(cred!.userHandle, "base64url").toString();
  const warnings = () =>
    logLines().filter((l) => l.msg === cloneWarning && l.user === sub && l.level === "WARN");
  expect(warnings()).toEqual([]);

  // Restore the passkey with a counter behind what iam has stored.
  await context.credentials.delete(cred!.id);
  await context.credentials.create(cred!.rpId, { ...cred!, signCount: 0 });
  await context.clearCookies();
  await signIn(page);
  expect(await session(context)).toBeDefined();
  // ...and iam logged it, naming the user and the counter it had stored.
  await expect.poll(() => warnings().map((l) => l.stored)).toEqual([cred!.signCount]);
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

// PRD §5.2, §5.4; RFC 9700 §4.7: /authorize binds the pending request to the
// browser with a __Host- cookie. A login page URL that leaks to another
// browser signs that browser in but ends on the error page, with no code;
// the request stays pending and finishes in its own browser.
test("a leaked login page URL can't finish the request in another browser", async ({
  page,
  context,
  admin,
  browser,
}) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);

  // Someone else, with a passkey of their own in their own browser.
  const username = uniqueName("other");
  const link = createUser(username);
  const other = await freshContext(browser);
  const otherPage = await other.newPage();
  await otherPage.goto(link);
  await otherPage.getByRole("button", { name: "Create a passkey" }).click();
  await expect(otherPage.getByRole("heading", { name: "Passkey registered" })).toBeVisible();

  // This browser starts an authorization request and must sign in.
  await context.clearCookies();
  const { verifier, challenge } = pkce();
  const tab = await context.newPage();
  await tab.goto(authorizeURL(client, challenge));
  await expect(tab).toHaveURL(/\/login\?request=[\w-]{43}$/);
  const binding = (await context.cookies(issuer)).find((c) => c.name === "__Host-iam_authorize");
  expect(binding).toMatchObject({ httpOnly: true, secure: true, sameSite: "Lax", path: "/", domain: "localhost" });

  // The URL leaks to the other browser, which signs in on it.
  await otherPage.goto(tab.url());
  await otherPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(otherPage).toHaveURL(/\/error\?reason=expired$/);
  await expect(otherPage.getByText("was started in another browser")).toBeVisible();
  await other.close();

  // The request is still pending here.
  const landed = await appRedirect(tab, () => appSignIn(tab));
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  expect(landed.searchParams.get("state")).toBe("st-e2e");
  await tab.close();
  const tokens = await exchange(page.request, client, landed.searchParams.get("code")!, verifier);
  expect(tokens.token_type).toBe("Bearer");
});

// PRD §5.2, §12: a user with one passkey who signs in through /authorize
// is asked to add a second one before going back to the app, and "Continue
// to app" then reaches the app with a code. The code waits for the choice.
// (Requests with max_age skip the prompt: oidc.spec's max_age=0 round trip
// goes through codeFlow, which expects no prompt for them.)
test("app login with one passkey: the second-passkey prompt, then Continue reaches the app", async ({
  page,
  context,
  admin,
}) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);
  await context.clearCookies();

  const { verifier, challenge } = pkce();
  const tab = await context.newPage();
  await tab.goto(authorizeURL(client, challenge));
  await expect(tab).toHaveURL(/\/login\?request=[\w-]{43}$/);
  await tab.getByRole("button", { name: "Sign in with a passkey" }).click();
  const heading = tab.getByRole("heading", { name: "Add a second passkey" });
  await expect(heading).toBeFocused();
  await expect(tab.getByText("You have only one passkey")).toBeVisible();
  await expect(tab).toHaveURL(/\/login\?request=[\w-]{43}$/);
  await expect(tab.getByRole("button", { name: "Add a second passkey" })).toBeEnabled();
  expect(await session(context)).toBeDefined(); // signed in already

  const landed = await appRedirect(tab, () => tab.getByRole("button", { name: "Continue to app" }).click());
  await tab.close();
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  expect(landed.searchParams.get("state")).toBe("st-e2e");
  const tokens = await exchange(page.request, client, landed.searchParams.get("code")!, verifier);
  expect(tokens.token_type).toBe("Bearer");
});

// Adding the second passkey on the prompt (on "another device") goes on to
// the app; from then on the user has two passkeys, and an app login goes
// straight back with no prompt (prompt=login forces the login page).
test("adding a passkey on the prompt reaches the app; with two passkeys there is no prompt", async ({
  page,
  admin,
  browser,
}) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);

  const user = await freshContext(browser);
  const userPage = await user.newPage();
  await userPage.goto(createUser(uniqueName("nudge")));
  await userPage.getByRole("button", { name: "Create a passkey" }).click();
  await expect(userPage.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  await user.clearCookies();

  const first = pkce();
  await userPage.goto(authorizeURL(client, first.challenge));
  await userPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(userPage.getByRole("heading", { name: "Add a second passkey" })).toBeVisible();
  // Another device: the first passkey leaves the virtual authenticator, or
  // excludeCredentials rightly refuses.
  const [old] = await user.credentials.get();
  await user.credentials.delete(old!.id);
  // After the add, its button goes away; focus moves to "Continue to
  // app", busy while the code is fetched (WCAG 2.4.3).
  const continuing = await hold(userPage, "POST", /^\/api\/login\/continue$/);
  await userPage.getByRole("button", { name: "Add a second passkey" }).click();
  await continuing.arrived;
  await expect(userPage.getByRole("status")).toHaveText("Passkey added.");
  const back = userPage.getByRole("button", { name: "Returning to the app…" });
  await expect(back).toBeFocused();
  await expect(back).toBeDisabled();
  let landed = await appRedirect(userPage, async () => continuing.release());
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  await exchange(page.request, client, landed.searchParams.get("code")!, first.verifier);
  expect(await user.credentials.get()).toHaveLength(1);

  const second = pkce();
  const tab = await user.newPage();
  await tab.goto(authorizeURL(client, second.challenge, { prompt: "login" }));
  await expect(tab).toHaveURL(/\/login\?request=[\w-]{43}$/);
  landed = await appRedirect(tab, () => tab.getByRole("button", { name: "Sign in with a passkey" }).click());
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  await exchange(page.request, client, landed.searchParams.get("code")!, second.verifier);
  await user.close();
});
