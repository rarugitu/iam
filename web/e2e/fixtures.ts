// Shared fixtures for the passkey E2E tests (PRD §9).
import {
  test as base,
  expect,
  type APIRequestContext,
  type Browser,
  type BrowserContext,
  type BrowserContextOptions,
  type Cookie,
  type Page,
} from "@playwright/test";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createServer, type ServerResponse } from "node:http";
import { createServer as createHTTPSServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { authDir, iamEnv, issuer, serverLog } from "./iam";
import { pageWords } from "./words";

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

// ---- CSP (PRD §6) ----
//
// Every context a test opens reports Content-Security-Policy violations
// two ways: the DOM's securitypolicyviolation event and CSP messages on the
// console. All three engines send both (checked with Playwright 1.65), and
// either alone fails a test. The csp fixture holds the running test's list
// and fails the test if it isn't empty at the end. Both reports reach the
// test asynchronously, so every open page is flushed before its context
// closes (flushContext), so that a report still in flight isn't lost with
// the context. The flush is best-effort: a report the browser raises after
// it (say, from a navigation still under way) can still be lost. Tests in a worker run one at a time, so one module-level list is
// enough.
export type Violation =
  | { source: "event"; directive: string; blocked: string; url: string }
  | { source: "console"; text: string; url: string };

let violations: Violation[] | undefined;
const watched = new Set<BrowserContext>();

// cspConsole matches the engines' console messages for a blocked load or
// inline code ("... violates the following Content Security Policy
// directive ..." and similar).
const cspConsole = /Content[ -]Security[ -]Policy/i;

async function watchCSP(context: BrowserContext) {
  await context.exposeBinding("__iamCSPViolation", (_source, v: { directive: string; blocked: string; url: string }) => {
    violations?.push({ source: "event", ...v });
  });
  await context.addInitScript(() => {
    const report = (window as unknown as { __iamCSPViolation(v: object): void }).__iamCSPViolation;
    document.addEventListener("securitypolicyviolation", (e) =>
      report({ directive: e.effectiveDirective, blocked: e.blockedURI, url: e.documentURI }),
    );
  });
  context.on("console", (msg) => {
    if ((msg.type() === "error" || msg.type() === "warning") && cspConsole.test(msg.text())) {
      violations?.push({ source: "console", text: msg.text(), url: msg.location().url });
    }
  });
  watched.add(context);
  context.on("close", () => watched.delete(context));
  // A context the test closes itself is flushed first.
  const close = context.close.bind(context);
  context.close = async (options) => {
    await flushContext(context);
    return close(options);
  };
}

// flushContext waits until every page of context has run a task queued
// after the test's last step (violation events are queued tasks too) and
// Playwright has received what the page sent before (bindings and console
// messages arrive in order).
async function flushContext(context: BrowserContext) {
  for (const page of context.pages()) {
    if (!page.isClosed()) {
      await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 0))).catch(() => {});
    }
  }
}

// flushCSP flushes every watched context that is still open.
export async function flushCSP() {
  for (const context of watched) {
    await flushContext(context);
  }
}

// freshContext is a second browser or device: no cookies, and an
// installed virtual authenticator with no passkeys. Like every context a
// test opens, it has the test's locale unless options set one.
export async function freshContext(browser: Browser, options: BrowserContextOptions = {}): Promise<BrowserContext> {
  const context = await browser.newContext({ baseURL: issuer, ignoreHTTPSErrors: true, ...options });
  await watchCSP(context);
  await context.credentials.install();
  return context;
}

// session returns the iam session cookie, if the context has one.
export async function session(context: BrowserContext): Promise<Cookie | undefined> {
  return (await context.cookies(issuer)).find((c) => c.name === sessionCookie);
}

// replay presents cookie, and nothing else, from a new browser and returns
// the status of a request that needs a live session (GET /api/passkeys):
// 200 while the session lives, 401 once its row is gone (PRD §5.3).
export async function replay(browser: Browser, cookie: Cookie): Promise<number> {
  const context = await browser.newContext({ baseURL: issuer, ignoreHTTPSErrors: true });
  try {
    await context.addCookies([cookie]);
    return (await context.request.get("/api/passkeys")).status();
  } finally {
    await context.close();
  }
}

// logLines returns the JSON lines iam has logged so far (slog on stderr,
// written to serverLog by playwright.config.ts). The text after the last
// newline may be a line iam is still writing, so it is left out.
export function logLines(): Record<string, unknown>[] {
  const lines = readFileSync(serverLog, "utf8").split("\n").slice(0, -1);
  return lines.filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as Record<string, unknown>);
}

// routed is for spec files that intercept requests (page.route, hold):
// Playwright can't route the requests of a WebKit page that a service
// worker controls (NAV §5.10), so those files run without the worker,
// with test.use(routed). Every other spec runs with it active.
export const routed = { serviceWorkers: "block" } as const;

export const test = base.extend<{ admin: Credential; csp: Violation[] }>({
  // csp is this test's list of CSP violations, from every context it
  // opens; it must be empty when the test ends. A test that provokes a
  // violation on purpose empties it itself.
  csp: [
    async ({}, use) => {
      const list: Violation[] = [];
      violations = list;
      await use(list);
      // Contexts still open (the test's own one is flushed by the context
      // fixture before it closes).
      await flushCSP();
      violations = undefined;
      watched.clear(); // a context left open isn't the next test's
      expect(list, "CSP violations (PRD §6)").toEqual([]);
    },
    { auto: true },
  ],

  // Every test context watches for CSP violations and gets the virtual
  // authenticator before its first page touches navigator.credentials.
  context: async ({ context, csp }, use) => {
    expect(csp).toBeDefined();
    await watchCSP(context);
    await context.credentials.install();
    await use(context);
    await flushContext(context);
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

// signIn runs a usernameless passkey login on iam's own login page and
// lands on My passkeys (NAV §5.1). A browser that is still signed in is
// signed out first, as signing in again used to do: the login page now
// sends a signed-in user home without asking (an app's prompt=login is the
// way to sign in again over a live session). It works in either page
// language. The page leaves iam first: once the session has ended (here,
// or by the test clearing cookies), a request an iam page still has in
// flight gets a 401 and the page goes to /login on its own, cutting into
// the page.goto below.
export async function signIn(page: Page) {
  await page.goto("about:blank");
  if (await session(page.context())) {
    expect((await page.request.post("/api/logout", { data: {} })).status()).toBe(200);
  }
  await page.goto("/login");
  const w = await pageWords(page);
  await page.getByRole("button", { name: w.signInButton }).click();
  await expect(page).toHaveURL("/passkeys");
  await expect(page.getByRole("heading", { name: w.myPasskeys, level: 1 })).toBeVisible();
}

// hold stops the page's next `method` request to an iam path matching
// `path` until release() is called, so a test can look at the page while a
// request runs (focus on busy buttons, WCAG 2.4.3). arrived resolves once
// the request is held. Other requests, and later matching ones, pass.
export async function hold(
  page: Page,
  method: string,
  path: RegExp,
): Promise<{ arrived: Promise<void>; release: () => void }> {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  let arrive!: () => void;
  const arrived = new Promise<void>((resolve) => (arrive = resolve));
  let held = false;
  await page.route(
    (url) => url.origin === issuer && path.test(url.pathname),
    async (route) => {
      if (held || route.request().method() !== method) {
        await route.fallback();
        return;
      }
      held = true;
      arrive();
      await released;
      await route.continue();
    },
  );
  return { arrived, release };
}

// ---- Fake relying party (PRD §5.4, §5.5) ----
//
// The app is a real HTTPS server on 127.0.0.1 in each worker process (with
// iam's test certificate), so its pages load after iam's redirects in
// every browser. A routed fake origin does not work: Playwright does not
// route the request that follows a server redirect (checked with 1.65),
// and an unresolvable app host leaves a failed navigation that lands late
// and interrupts the next goto (Firefox). Its URIs are registered exactly,
// port included. It is https, not a loopback http URI: those always need a
// passkey ceremony (PRD §5.4), so SSO and silent renewal need an https
// app. It is cross-site to iam (another host).
function appPage(_req: unknown, res: ServerResponse) {
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end("<!doctype html><title>app</title><p>app</p>");
}
const appServer = createHTTPSServer(
  { cert: readFileSync(iamEnv.IAM_TLS_CERT!), key: readFileSync(iamEnv.IAM_TLS_KEY!) },
  appPage,
);
await new Promise<void>((resolve) => appServer.listen(0, "127.0.0.1", resolve));
appServer.unref();

export const rp = `https://127.0.0.1:${(appServer.address() as AddressInfo).port}`;
export const callback = `${rp}/cb`;
export const afterLogout = `${rp}/bye`;

// A native app or dev server on a loopback http URI (PRD §5.4, RFC 8252
// §7.3): registered without a port, it matches this one's.
const loopbackServer = createServer(appPage);
await new Promise<void>((resolve) => loopbackServer.listen(0, "127.0.0.1", resolve));
loopbackServer.unref();

export const loopbackApp = `http://127.0.0.1:${(loopbackServer.address() as AddressInfo).port}`;

// appRedirect runs navigate and waits for the browser to land on the app;
// it returns the app page's URL.
export async function appRedirect(page: Page, navigate: () => Promise<unknown>): Promise<URL> {
  await navigate();
  await page.waitForURL((url) => url.origin === rp);
  return new URL(page.url());
}

// appSignIn signs in on the login page iam opened for an app
// (/login?request=<id>). The E2E admins have one passkey, so iam first
// asks them to add a second one (PRD §5.2); "Continue to app" goes on to
// the app. Requests with max_age skip that prompt (nudge: false). Use it
// inside appRedirect.
export async function appSignIn(page: Page, { nudge = true }: { nudge?: boolean } = {}): Promise<void> {
  const w = await pageWords(page);
  await page.getByRole("button", { name: w.signInButton }).click();
  if (nudge) {
    await expect(page.getByRole("heading", { name: w.addSecond })).toBeVisible();
    await page.getByRole("button", { name: w.continueToApp }).click();
  }
}

// pkce returns a fresh RFC 7636 S256 verifier and its challenge.
export function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

export type App = {
  client: string;
  redirectURIs?: string[];
  postLogoutURIs?: string[];
  roles?: string[];
};

// registerApp creates a public client through the admin API with the
// signed-in admin's session (request shares the browser context's
// cookies) and returns its client_id.
export async function registerApp(request: APIRequestContext, app: Omit<App, "client"> = {}): Promise<string> {
  const client = uniqueName("app");
  const ok = async (res: Promise<{ status(): number }>, status: number) => expect((await res).status()).toBe(status);
  await ok(request.post("/api/admin/clients", { data: { client_id: client } }), 201);
  for (const uri of app.redirectURIs ?? [callback]) {
    await ok(request.post(`/api/admin/clients/${client}/redirect_uris`, { data: { uri } }), 204);
  }
  for (const uri of app.postLogoutURIs ?? []) {
    await ok(request.post(`/api/admin/clients/${client}/post_logout_redirect_uris`, { data: { uri } }), 204);
  }
  for (const name of app.roles ?? []) {
    await ok(request.post(`/api/admin/clients/${client}/roles`, { data: { name } }), 204);
  }
  return client;
}

// grant gives the user sub the role on client through the admin API.
export async function grant(request: APIRequestContext, sub: string, client: string, role: string) {
  expect((await request.put(`/api/admin/users/${sub}/roles/${client}/${role}`)).status()).toBe(204);
}

// authorizeURL is an authorization request for client with the given PKCE
// challenge; extra adds or overrides parameters.
export function authorizeURL(client: string, challenge: string, extra: Record<string, string> = {}): string {
  return (
    "/authorize?" +
    new URLSearchParams({
      client_id: client,
      redirect_uri: callback,
      response_type: "code",
      scope: "openid",
      state: "st-e2e",
      nonce: "n-e2e",
      code_challenge: challenge,
      code_challenge_method: "S256",
      ...extra,
    }).toString()
  );
}

export type Tokens = { access_token: string; id_token: string; token_type: string; expires_in: number; scope: string };

// exchange redeems a code at /token as a public client with the verifier.
export async function exchange(request: APIRequestContext, client: string, code: string, verifier: string): Promise<Tokens> {
  const res = await request.post("/token", {
    form: { grant_type: "authorization_code", code, redirect_uri: callback, client_id: client, code_verifier: verifier },
  });
  expect(res.status(), await res.text()).toBe(200);
  return (await res.json()) as Tokens;
}

export type JWT = { header: Record<string, unknown>; claims: Record<string, unknown> };

// verified checks a token's RS256 signature against /jwks.json and returns
// its header and claims.
export async function verified(request: APIRequestContext, token: string): Promise<JWT> {
  const [h, p, sig] = token.split(".");
  const header = JSON.parse(Buffer.from(h!, "base64url").toString()) as Record<string, unknown>;
  expect(header.alg).toBe("RS256");
  const jwks = (await (await request.get("/jwks.json")).json()) as { keys: Record<string, string>[] };
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  expect(jwk, "the token's kid is published").toBeDefined();
  const key = createPublicKey({ key: jwk!, format: "jwk" });
  expect(verify("RSA-SHA256", Buffer.from(`${h}.${p}`), key, Buffer.from(sig!, "base64url"))).toBe(true);
  return { header, claims: JSON.parse(Buffer.from(p!, "base64url").toString()) as Record<string, unknown> };
}

// codeFlow sends the browser through /authorize for client, in a new tab
// of page's context, and returns the tokens. With login, iam must show its
// login page first, and the passkey ceremony runs; without, the session
// must answer at once. A new tab per round trip: in WebKit (Playwright
// 1.65) the fourth iam-to-app redirect on one page that ran a ceremony
// fails inside Playwright with "Assertion error".
export async function codeFlow(
  page: Page,
  client: string,
  { login, extra = {} }: { login: boolean; extra?: Record<string, string> },
): Promise<Tokens> {
  const { verifier, challenge } = pkce();
  const url = authorizeURL(client, challenge, extra);
  const tab = await page.context().newPage();
  let landed: URL;
  if (login) {
    await tab.goto(url);
    await expect(tab).toHaveURL(/\/login\?request=[\w-]{43}$/);
    landed = await appRedirect(tab, () => appSignIn(tab, { nudge: extra.max_age === undefined }));
  } else {
    landed = await appRedirect(tab, () => tab.goto(url));
  }
  await tab.close();
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  const params = landed.searchParams;
  expect(params.get("error")).toBeNull();
  expect(params.get("state")).toBe(extra.state ?? "st-e2e");
  expect(params.get("iss")).toBe(issuer);
  return exchange(page.request, client, params.get("code")!, verifier);
}

// newUser creates a user through the admin API with page's admin session,
// optionally as an admin, and enrolls them in a fresh browser, which ends
// signed in. The browser has the test's locale unless locale sets one.
export async function newUser(
  page: Page,
  browser: Browser,
  {
    admin = false,
    username = uniqueName(admin ? "nav-admin" : "nav-user"),
    locale,
  }: { admin?: boolean; username?: string; locale?: string } = {},
) {
  const res = await page.request.post("/api/admin/users", { data: { username } });
  expect(res.status()).toBe(201);
  const { user, link } = (await res.json()) as { user: { sub: string }; link: { url: string } };
  if (admin) await grant(page.request, user.sub, "iam", "admin");
  const context = await freshContext(browser, locale ? { locale } : {});
  const userPage = await context.newPage();
  const url = new URL(link.url);
  await userPage.goto(url.pathname + url.hash);
  const w = await pageWords(userPage);
  await userPage.getByRole("button", { name: w.create }).click();
  await expect(userPage.getByRole("heading", { name: w.registered })).toBeVisible();
  return { sub: user.sub, username, context, page: userPage };
}

// addPasskey adds a passkey on My passkeys, which page shows, from the
// context's virtual authenticator. The authenticator already holds the
// account's passkeys, which excludeCredentials refuses (PRD §5.2), so they
// are set aside for the ceremony and put back after it.
export async function addPasskey(page: Page) {
  const w = await pageWords(page);
  const credentials = page.context().credentials;
  const held = await credentials.get();
  for (const c of held) await credentials.delete(c.id);
  await page.getByRole("button", { name: w.addPasskey }).click();
  await expect(page.getByRole("status")).toHaveText(w.passkeyAdded);
  for (const c of held) await credentials.create(c.rpId, c);
}
