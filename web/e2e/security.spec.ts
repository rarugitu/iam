// Browser-side security rules (PRD §6). CSRF: /api/* refuses a
// state-changing request from any other origin, including another origin
// on the same site, which gets the SameSite=Lax session cookie. CSP: every
// page sends the §6 headers and renders without a violation; the csp
// fixture (fixtures.ts) fails any test in any spec that causes one.
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import type { Page, Response } from "@playwright/test";
import { expect, flushCSP, rp, signIn, test, uniqueName } from "./fixtures";
import { iamEnv } from "./iam";

// sibling is another origin on iam's site (same host, another port), the
// strongest CSRF attacker short of XSS: the browser sends iam's Lax cookie
// with its requests. rp (https://127.0.0.1) is a cross-site one.
const siblingServer = createServer(
  { cert: readFileSync(iamEnv.IAM_TLS_CERT!), key: readFileSync(iamEnv.IAM_TLS_KEY!) },
  (_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><title>sibling</title><p>sibling</p>");
  },
);
await new Promise<void>((resolve) => siblingServer.listen(0, "127.0.0.1", resolve));
siblingServer.unref();
const sibling = `https://localhost:${(siblingServer.address() as AddressInfo).port}`;

// The PRD §6 headers on every response.
const csp = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

function expectSecurityHeaders(res: { headers(): Record<string, string> } | null) {
  expect(res, "a response").not.toBeNull();
  const h = res!.headers();
  expect(h["content-security-policy"]).toBe(csp);
  expect(h["strict-transport-security"]).toBe("max-age=63072000");
  expect(h["referrer-policy"]).toBe("no-referrer");
  expect(h["x-content-type-options"]).toBe("nosniff");
}

// createUser creates an invited user through the admin API and returns its
// sub; status reads its status back.
async function createUser(page: Page): Promise<string> {
  const res = await page.request.post("/api/admin/users", { data: { username: uniqueName("sec") } });
  expect(res.status()).toBe(201);
  return ((await res.json()) as { user: { sub: string } }).user.sub;
}

async function status(page: Page, sub: string): Promise<string> {
  const res = await page.request.get(`/api/admin/users/${sub}`);
  expect(res.status()).toBe(200);
  return ((await res.json()) as { user: { status: string } }).user.status;
}

test.describe("CSRF", () => {
  test.beforeEach(async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
  });

  for (const [name, origin] of [
    ["another origin on the same site", sibling],
    ["a cross-site app", rp],
  ] as const) {
    test(`a fetch or form POST to /api from ${name} is refused`, async ({ page, context, baseURL, csp: violations }) => {
      const sub = await createUser(page);
      const target = `${baseURL}/api/admin/users/${sub}/disable`;
      const attacker = await context.newPage();
      await attacker.goto(`${origin}/`);
      const isTarget = (r: Response) => r.url() === target && r.request().method() === "POST";

      // A simple request (no body, no custom header): no CORS preflight,
      // so the browser sends it and only the server can refuse it.
      const fetched = attacker.waitForResponse(isTarget);
      await attacker.evaluate(async (url) => {
        await fetch(url, { method: "POST", mode: "no-cors", credentials: "include" }).catch(() => undefined);
      }, target);
      expect((await fetched).status()).toBe(403);

      // A top-level form POST: the classic CSRF.
      const posted = attacker.waitForResponse(isTarget);
      await attacker.evaluate((url) => {
        const form = document.createElement("form");
        form.method = "POST";
        form.action = url;
        document.body.append(form);
        form.submit();
      }, target);
      expect((await posted).status()).toBe(403);
      // The browser shows the 403's body as a text document under iam's
      // CSP. WebKit's built-in text view styles it inline (a <pre style>),
      // which the policy blocks: reports for this URL that are the
      // browser's doing, not iam's. Only those are dropped.
      await attacker.waitForURL(target);
      await flushCSP();
      await attacker.close();
      const viewer = (v: (typeof violations)[number]) =>
        v.url === target &&
        (v.source === "event" ? v.directive.startsWith("style-src") : /\bstyle/i.test(v.text));
      violations.splice(0, violations.length, ...violations.filter((v) => !viewer(v)));
      expect(await status(page, sub)).toBe("invited");

      // The same request from iam's own page goes through: only the origin
      // made the difference.
      const own = await page.evaluate(async (url) => (await fetch(url, { method: "POST" })).status, target);
      expect(own).toBe(204);
      expect(await status(page, sub)).toBe("disabled");
    });
  }
});

test.describe("CSP", () => {
  test("the csp fixture sees a blocked inline script", async ({ page, csp: violations }) => {
    // Without this, "no violations" in the other tests could mean the
    // watcher is broken in this browser.
    await page.goto("/login");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    const ran = await page.evaluate(() => {
      const s = document.createElement("script");
      s.textContent = "window.__inlineRan = true";
      document.head.append(s);
      return (window as unknown as { __inlineRan?: boolean }).__inlineRan ?? false;
    });
    expect(ran).toBe(false);
    const from = (source: string) => violations.filter((v) => v.source === source);
    await expect.poll(() => from("event")).toEqual([
      expect.objectContaining({ directive: expect.stringMatching(/^script-src/) }),
    ]);
    // Both report channels work: every engine also logs it on the console.
    await expect.poll(() => from("console").length).toBe(1);
    await flushCSP();
    violations.length = 0;
  });

  test("every page sends the §6 headers and renders without a violation", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    // Each path and the h1 it must render: the SPA's script loaded and ran
    // under the policy.
    const visit = async (path: string, heading: string | RegExp) => {
      expectSecurityHeaders(await page.goto(path));
      await expect(page.getByRole("heading", { level: 1 })).toHaveText(heading);
    };

    // Signed out.
    await visit("/login", "Sign in");
    await visit("/enroll#not-a-token", /./);
    await visit("/error", /./);
    await visit("/not-a-page", /./);
    await visit("/signed-out", /./);
    await visit("/authorize?client_id=not-a-client", /./);
    await visit("/logout", /./);

    // Signed in, every admin page, and the QR code.
    await signIn(page);
    await visit("/passkeys", "My passkeys");
    await visit("/admin/users", "Users");
    const username = uniqueName("sec-qr");
    await page.getByLabel("New user's username").fill(username);
    await page.getByRole("button", { name: "Create user" }).click();
    await expect(page.getByRole("img", { name: `QR code of the enrollment link for ${username}` })).toBeVisible();
    await page.getByRole("link", { name: username, exact: true }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(username);
    await page.getByRole("button", { name: "Issue enrollment link" }).click();
    await expect(page.getByRole("img", { name: `QR code of the enrollment link for ${username}` })).toBeVisible();
    await visit("/admin/clients", /./);
    await visit("/admin/clients/iam", "iam");
    await visit("/admin/audit", /./);
    await visit("/logout", /./);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/signed-out$/);

    // Non-HTML responses carry the headers too.
    for (const path of ["/.well-known/openid-configuration", "/jwks.json", "/api/passkeys"]) {
      expectSecurityHeaders(await page.request.get(path));
    }
  });
});
