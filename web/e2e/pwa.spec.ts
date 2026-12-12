// The installable app (NAV §5.10, §8): the web app manifest, its icons,
// the index.html tags, Chromium's own installability check, and the
// service worker that shows the offline page and leaves everything else,
// above all an app's sign-in and logout, to the browser.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, type Page, type Response } from "@playwright/test";
import { authorizeURL, expect, freshContext, pkce, registerApp, signIn, test } from "./fixtures";
import { issuer } from "./iam";

const manifest = {
  id: "/",
  name: "iam",
  short_name: "iam",
  start_url: "/",
  scope: "/",
  display: "standalone",
  theme_color: "#ffffff",
  background_color: "#f4f5f7",
  icons: [
    { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
    { src: "/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
  ],
};

const schemes = ["light", "dark"] as const;

// themeVar reads a theme variable of styles.css in the page's scheme, as
// #rrggbb (the built stylesheet may shorten #ffffff to #fff).
async function themeVar(page: Page, name: string): Promise<string> {
  const v = await page.evaluate((n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim().toLowerCase(), name);
  return /^#[0-9a-f]{3}$/.test(v) ? `#${[...v.slice(1)].map((c) => c + c).join("")}` : v;
}

test.describe("manifest and icons", () => {
  test("the manifest has exactly the NAV §5.10 members and is served as a manifest", async ({ page }) => {
    const res = await page.request.get("/manifest.webmanifest");
    expect(res.status()).toBe(200);
    expect(res.headers()["content-type"]).toBe("application/manifest+json");
    expect(res.headers()["cache-control"]).toBe("no-cache");
    expect(res.headers()["content-security-policy"]).toContain("default-src 'self'");
    expect(JSON.parse(await res.text())).toEqual(manifest);
  });

  test("each icon is a PNG of its declared size, and the maskable one is opaque to the corners", async ({ page }) => {
    await page.goto("/login");
    for (const icon of manifest.icons) {
      const res = await page.request.get(icon.src);
      expect(res.headers()["content-type"]).toBe("image/png");
      const png = await res.body();
      expect(png.subarray(1, 4).toString()).toBe("PNG");
      expect(`${png.readUInt32BE(16)}x${png.readUInt32BE(20)}`).toBe(icon.sizes);
    }
    // Decoded by the browser, from iam's own origin (the CSP allows it).
    const corners = await page.evaluate(async () => {
      const img = new Image();
      img.src = "/icon-maskable-512.png";
      await img.decode();
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 512;
      const ctx = canvas.getContext("2d")!;
      ctx.drawImage(img, 0, 0);
      return [
        [0, 0],
        [511, 0],
        [0, 511],
        [511, 511],
      ].map(([x, y]) => ctx.getImageData(x!, y!, 1, 1).data[3]);
    });
    expect(corners).toEqual([255, 255, 255, 255]);
  });

  test("index.html links the manifest, and its colours are the theme's", async ({ page }) => {
    await page.goto("/login");
    await expect(page.locator('link[rel="manifest"]')).toHaveAttribute("href", "/manifest.webmanifest");
    await expect(page.locator('meta[name="apple-mobile-web-app-title"]')).toHaveAttribute("content", "iam");
    for (const scheme of schemes) {
      await page.emulateMedia({ colorScheme: scheme });
      const meta = await page
        .locator(`meta[name="theme-color"][media="(prefers-color-scheme: ${scheme})"]`)
        .getAttribute("content");
      expect(meta, `theme-color, ${scheme}`).toBe(await themeVar(page, "--surface"));
    }
    await page.emulateMedia({ colorScheme: "light" });
    expect(manifest.theme_color).toBe(await themeVar(page, "--surface"));
    expect(manifest.background_color).toBe(await themeVar(page, "--bg"));
  });

  test("start_url goes home: My passkeys signed in, sign-in otherwise", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await page.goto(manifest.start_url);
    await expect(page).toHaveURL("/login");
    await signIn(page);
    await page.goto(manifest.start_url);
    await expect(page).toHaveURL("/passkeys");
  });
});

// Chrome's own check (DevTools protocol), in a persistent profile: Chrome
// never installs from an incognito one, which Playwright's contexts are.
test("Chromium finds iam installable", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the DevTools protocol's installability check is Chromium's");
  const dir = mkdtempSync(join(tmpdir(), "iam-pwa-"));
  const context = await chromium.launchPersistentContext(dir, {
    ignoreHTTPSErrors: true,
    args: ["--ignore-certificate-errors"],
  });
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto(`${issuer}/login`);
    const cdp = await context.newCDPSession(page);
    await expect
      .poll(async () => (await cdp.send("Page.getInstallabilityErrors")).installabilityErrors, { timeout: 15_000 })
      .toEqual([]);
    const app = await cdp.send("Page.getAppManifest");
    expect(app.errors).toEqual([]);
    const parsed = app.manifest;
    expect(parsed?.id).toBe(`${issuer}/`);
    expect(parsed?.startUrl).toBe(`${issuer}/`);
    expect(parsed?.scope).toBe(`${issuer}/`);
    expect(parsed?.display).toBe("kStandalone"); // the protocol's enum name
  } finally {
    await context.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// controlled loads iam once so the worker installs, then reloads, so the
// page is controlled by it.
async function controlled(page: Page) {
  await page.goto("/login");
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  expect(await page.evaluate(() => navigator.serviceWorker.controller?.scriptURL)).toBe(`${issuer}/sw.js`);
}

test.describe("service worker", () => {
  test("it registers with scope / in every engine and stores nothing", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await controlled(page);
    expect(await page.evaluate(async () => (await navigator.serviceWorker.getRegistration())?.scope)).toBe(`${issuer}/`);
    const res = await page.request.get("/sw.js");
    expect(res.headers()["content-type"]).toMatch(/^text\/javascript/);
    expect(res.headers()["cache-control"]).toBe("no-cache");
    await signIn(page);
    for (const path of ["/passkeys", "/admin/users", "/admin/clients", "/admin/audit", "/signed-out", "/nope"]) {
      await page.goto(path);
    }
    expect(await page.evaluate(() => caches.keys())).toEqual([]);
    expect(await page.evaluate(async () => (await indexedDB.databases()).map((d) => d.name))).toEqual([]);
  });

  test.describe("offline page", () => {
    // Playwright's offline mode doesn't reach a Firefox worker's own
    // fetches, so Firefox can't show the page here; it runs the rest.
    test.skip(({ browserName }) => browserName === "firefox", "offline emulation doesn't reach Firefox's worker");

    for (const [locale, text] of [
      ["en-US", { lang: "en", title: "No connection · iam", heading: "Can't reach iam", retry: "Try again" }],
      ["pl-PL", { lang: "pl", title: "Brak połączenia · iam", heading: "Nie można połączyć się z iam", retry: "Spróbuj ponownie" }],
    ] as const) {
      test(`a UI page shows it when the network fails (${locale})`, async ({ browser }) => {
        const context = await freshContext(browser, { locale });
        try {
          const page = await context.newPage();
          await controlled(page);
          await context.setOffline(true);
          for (const path of ["/passkeys", "/login", "/admin/users"]) {
            const res = (await page.goto(path)) as Response;
            expect(res.status()).toBe(503);
            expect(res.fromServiceWorker()).toBe(true);
            const h = res.headers();
            expect(h["content-security-policy"]).toMatch(
              /^default-src 'none'; style-src 'sha256-[A-Za-z0-9+/]+={0,2}'; base-uri 'none'; frame-ancestors 'none'$/,
            );
            expect(h["cache-control"]).toBe("no-store");
            expect(h["x-content-type-options"]).toBe("nosniff");
            expect(h["referrer-policy"]).toBe("no-referrer");
            await expect(page).toHaveTitle(text.title);
            await expect(page.locator("html")).toHaveAttribute("lang", text.lang);
            await expect(page.getByRole("heading", { level: 1, name: text.heading })).toBeVisible();
            // Nothing from the request is in the page.
            expect(await page.content()).not.toContain(path);
          }
          // Its colours are the theme's, in both schemes: the card on the
          // page background, as on iam's own pages.
          const offline: Record<string, string[]> = {};
          for (const scheme of schemes) {
            await page.emulateMedia({ colorScheme: scheme });
            offline[scheme] = await page.evaluate(() => [
              getComputedStyle(document.body).backgroundColor,
              getComputedStyle(document.querySelector("main")!).backgroundColor,
            ]);
          }
          await context.setOffline(false);
          await page.getByRole("link", { name: text.retry }).click();
          await expect(page).toHaveURL("/login");
          await expect(page.locator("main h1")).not.toHaveText(text.heading);
          for (const scheme of schemes) {
            await page.emulateMedia({ colorScheme: scheme });
            const online = await page.evaluate(() => [
              getComputedStyle(document.body).backgroundColor,
              getComputedStyle(document.querySelector(".card")!).backgroundColor,
            ]);
            expect(offline[scheme], `offline page colours, ${scheme}`).toEqual(online);
          }
        } finally {
          await context.close();
        }
      });
    }

    test("server paths get no answer from it: the browser shows its own error", async ({ page }) => {
      await controlled(page);
      await page.context().setOffline(true);
      for (const path of [
        "/authorize?client_id=x",
        "/logout",
        "/.well-known/openid-configuration",
        "/api/me",
        "/jwks.json",
        // Go decodes these to /authorize and /api/me before routing.
        "/%61uthorize?client_id=x",
        "/%61pi/me",
      ]) {
        const failed = await page.goto(path).then(
          () => "answered",
          (e: Error) => e.message,
        );
        expect(failed, path).not.toBe("answered");
      }
      await page.context().setOffline(false);
    });
  });

  test("online, it leaves the OIDC endpoints, the API and the assets to the browser", async ({ page, admin }) => {
    test.skip(page.context().browser()?.browserType().name() !== "chromium", "Response.fromServiceWorker is Chromium's");
    expect(admin).toBeDefined();
    await controlled(page);
    await signIn(page);
    const seen: Response[] = [];
    page.on("response", (r) => seen.push(r));
    // An app's sign-in with a live session: /authorize redirects at once.
    const client = await registerApp(page.request);
    const { challenge } = pkce();
    await page.goto(authorizeURL(client, challenge)).catch(() => {});
    await page.goto("/passkeys");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.goto("/logout");
    await page.waitForURL(/\/sign-out|\/signed-out/);
    const byPath = (p: RegExp) => seen.filter((r) => p.test(new URL(r.url()).pathname));
    for (const p of [/^\/authorize$/, /^\/logout$/, /^\/api\//, /^\/assets\//]) {
      const rs = byPath(p);
      expect(rs.length, `responses for ${p}`).toBeGreaterThan(0);
      for (const r of rs) expect(r.fromServiceWorker(), r.url()).toBe(false);
    }
    // A UI page passes through it, unchanged.
    expect(byPath(/^\/passkeys$/).every((r) => r.fromServiceWorker() && r.status() === 200)).toBe(true);
  });

  test("a server error for a UI page reaches the page unchanged, not as the offline page", async ({ context, page }) => {
    test.skip(page.context().browser()?.browserType().name() !== "chromium", "routing a worker's fetch is Chromium's");
    await controlled(page);
    await context.route(
      (url) => url.pathname === "/passkeys",
      (route) => route.fulfill({ status: 502, contentType: "text/plain", body: "bad gateway from traefik" }),
    );
    const res = (await page.goto("/passkeys")) as Response;
    expect(res.status()).toBe(502);
    await expect(page.locator("body")).toHaveText("bad gateway from traefik");
  });
});

