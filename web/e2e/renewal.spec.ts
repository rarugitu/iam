// Silent renewal (PRD §5.4, §8): /authorize?prompt=none answers with a bare
// redirect, never HTML, so apps can run it in a hidden iframe despite
// frame-ancestors 'none'. The iframe test runs in the same-site project
// (playwright.config.ts), where iam and the app share example.test.
import type { BrowserContext, Page } from "@playwright/test";
import {
  appRedirect,
  authorizeURL,
  callback,
  codeFlow,
  exchange,
  expect,
  pkce,
  registerApp,
  signIn,
  test,
  uniqueName,
  verified,
} from "./fixtures";
import { cliWith, enrollLink, issuer, sameSiteApp, sameSiteEnv, sameSiteIssuer } from "./iam";

test("prompt=none with a session: a bare redirect with a code", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);
  const signedIn = await codeFlow(page, client, { login: false });
  const authTime = (await verified(page.request, signedIn.id_token)).claims.auth_time;

  const { verifier, challenge } = pkce();
  const res = await page.request.get(authorizeURL(client, challenge, { prompt: "none" }), { maxRedirects: 0 });
  expect(res.status()).toBe(302);
  expect(await res.body()).toHaveLength(0);
  expect(res.headers()["content-type"]).toBeUndefined();
  const params = new URL(res.headers()["location"]!).searchParams;
  expect(res.headers()["location"]!.startsWith(`${callback}?`)).toBe(true);
  expect(params.get("state")).toBe("st-e2e");
  expect(params.get("iss")).toBe(issuer);

  // The renewed tokens carry the original sign-in's auth_time.
  const tokens = await exchange(page.request, client, params.get("code")!, verifier);
  expect((await verified(page.request, tokens.id_token)).claims.auth_time).toBe(authTime);

  // The same in a top-level browser navigation.
  await codeFlow(page, client, { login: false, extra: { prompt: "none" } });
});

test("prompt=none without a session, or when a new sign-in is due: login_required", async ({ page, context, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);
  const { challenge } = pkce();

  const loginRequired = async (extra: Record<string, string>) => {
    const res = await page.request.get(authorizeURL(client, challenge, { prompt: "none", ...extra }), { maxRedirects: 0 });
    expect(res.status()).toBe(302);
    expect(await res.body()).toHaveLength(0);
    const location = res.headers()["location"]!;
    expect(location.startsWith(`${callback}?`), location).toBe(true);
    const params = new URL(location).searchParams;
    expect(params.get("error"), JSON.stringify(extra)).toBe("login_required");
    expect(params.get("code")).toBeNull();
    expect(params.get("state")).toBe("st-e2e");
    expect(params.get("iss")).toBe(issuer);
  };
  await loginRequired({ max_age: "0" });
  await context.clearCookies();
  await loginRequired({});

  // In the browser: no login page, straight back to the app.
  const landed = await appRedirect(page, () => page.goto(authorizeURL(client, challenge, { prompt: "none" })));
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  expect(landed.searchParams.get("error")).toBe("login_required");
});

// renewInIframe loads the app page, runs /authorize?prompt=none in a hidden
// iframe the way an SPA renews, and returns the iframe's callback query.
// The app's page at app.example.test is routed in the browser. Playwright
// doesn't route the request that follows iam's redirect, and the name maps
// to a closed port, so the iframe's callback can't load: its URL is read
// from the navigation request (Chromium reports it, then fails it).
async function renewInIframe(page: Page, client: string, challenge: string): Promise<URLSearchParams> {
  await page.goto(`${sameSiteApp}/`);
  const src = sameSiteIssuer + authorizeURL(client, challenge, { prompt: "none", redirect_uri: `${sameSiteApp}/cb` });
  const landed = page.waitForRequest(
    (req) => req.isNavigationRequest() && req.frame() !== page.mainFrame() && new URL(req.url()).origin === sameSiteApp,
  );
  await page.evaluate((src) => {
    const frame = document.createElement("iframe");
    frame.hidden = true;
    frame.src = src;
    document.body.append(frame);
  }, src);
  const url = new URL((await landed).url());
  expect(`${url.origin}${url.pathname}`).toBe(`${sameSiteApp}/cb`);
  return url.searchParams;
}

async function answerApp(context: BrowserContext) {
  await context.route(`${sameSiteApp}/`, (route) =>
    route.fulfill({ contentType: "text/html", body: "<!doctype html><title>app</title><p>app</p>" }),
  );
}

test("@same-site silent renewal works in a hidden iframe on a same-site app", async ({ page, context }) => {
  // This iam has no admins from the setup project: create one through the
  // CLI and enroll it in this browser, which ends signed in.
  const username = uniqueName("renew");
  await page.goto(enrollLink(cliWith(sameSiteEnv, "admin", "create", username), sameSiteIssuer));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();

  // Node can't resolve the example.test names, so everything goes through
  // the browser: register the app from an iam page.
  const client = uniqueName("app");
  const status = await page.evaluate(
    async ({ client, uri }) => {
      const json = { method: "POST", headers: { "Content-Type": "application/json" } };
      const a = await fetch("/api/admin/clients", { ...json, body: JSON.stringify({ client_id: client }) });
      const b = await fetch(`/api/admin/clients/${client}/redirect_uris`, { ...json, body: JSON.stringify({ uri }) });
      return [a.status, b.status];
    },
    { client, uri: `${sameSiteApp}/cb` },
  );
  expect(status).toEqual([201, 204]);
  await answerApp(context);

  // The session cookie reaches the iframe: a code, redeemed by the app's
  // own script at /token (CORS, PRD §5.4).
  const { verifier, challenge } = pkce();
  const params = await renewInIframe(page, client, challenge);
  expect(params.get("error")).toBeNull();
  expect(params.get("state")).toBe("st-e2e");
  expect(params.get("iss")).toBe(sameSiteIssuer);
  const tokens = await page.evaluate(
    async ({ token, form }) => {
      const res = await fetch(token, { method: "POST", body: new URLSearchParams(form) });
      return { status: res.status, body: (await res.json()) as { id_token?: string } };
    },
    {
      token: `${sameSiteIssuer}/token`,
      form: {
        grant_type: "authorization_code",
        code: params.get("code")!,
        redirect_uri: `${sameSiteApp}/cb`,
        client_id: client,
        code_verifier: verifier,
      },
    },
  );
  expect(tokens.status).toBe(200);
  const claims = JSON.parse(Buffer.from(tokens.body.id_token!.split(".")[1]!, "base64url").toString());
  expect(claims).toMatchObject({ iss: sameSiteIssuer, aud: client, preferred_username: username });

  // Signed out of iam: the iframe gets login_required, still without HTML.
  await context.clearCookies();
  const after = await renewInIframe(page, client, challenge);
  expect(after.get("error")).toBe("login_required");
  expect(after.get("code")).toBeNull();
});
