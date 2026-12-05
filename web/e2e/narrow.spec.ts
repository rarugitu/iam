// Phone layouts (NAV §5.6, §8), run by the narrow project: every page, in
// the states the other specs reach, at 320 and 390 px, in English and in
// Polish, whose longer text must fit too (LANG §5.8). Checks reflow (no
// sideways scrolling, WCAG 1.4.10), target sizes (WCAG 2.5.8), the top
// bar's 44 px items, the stacked admin tables and dialogs that fit.
import type { Page } from "@playwright/test";
import {
  addPasskey,
  authorizeURL,
  callback,
  expect,
  freshContext,
  loopbackApp,
  newUser,
  pkce,
  registerApp,
  signIn,
  test,
  uniqueName,
} from "./fixtures";
import { locales, words, type Lang } from "./words";

const widths = [320, 390];

type Want = { bar?: boolean; stacked?: boolean };

// layoutProblems runs in the page and lists what breaks the NAV §5.6 rules.
function layoutProblems({ bar, stacked }: Want): string[] {
  const doc = document.documentElement;
  const vw = doc.clientWidth;
  const out: string[] = [];
  if (doc.scrollWidth > vw) out.push(`the page scrolls sideways (${doc.scrollWidth} > ${vw})`);
  const label = (el: Element) =>
    `<${el.tagName.toLowerCase()}> "${(el.getAttribute("aria-label") ?? el.textContent ?? "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 40)}"`;
  // Visually hidden text is 1 px; it isn't a target anyone taps.
  const shown = (el: Element) => {
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1 && getComputedStyle(el).visibility !== "hidden";
  };
  // WCAG 2.5.8's inline exception: a link inside a sentence.
  const inSentence = (el: Element) =>
    el.tagName === "A" &&
    getComputedStyle(el).display === "inline" &&
    (el.parentElement?.textContent ?? "").trim() !== (el.textContent ?? "").trim();
  for (const el of document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea")) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.left < -0.5 || r.right > vw + 0.5) out.push(`${label(el)} reaches outside the viewport`);
    if ((r.width < 24 || r.height < 24) && !inSentence(el)) {
      out.push(`${label(el)} is ${Math.round(r.width)}×${Math.round(r.height)} px`);
    }
  }
  const header = document.querySelector("header.topbar");
  if (bar && !header) out.push("no top bar");
  if (!bar && header) out.push("a top bar on a page that has none");
  for (const el of header?.querySelectorAll("a[href], button") ?? []) {
    if (shown(el) && el.getBoundingClientRect().height < 44) {
      out.push(`bar item ${label(el)} is ${Math.round(el.getBoundingClientRect().height)} px tall`);
    }
  }
  if (stacked) {
    const tables = document.querySelectorAll("table.list");
    if (tables.length === 0) out.push("no table");
    for (const t of tables) {
      if (getComputedStyle(t).display !== "block") out.push("a table is not stacked");
      if ((t.querySelector("thead")?.getBoundingClientRect().height ?? 0) > 1) out.push("a table's header row shows");
    }
    // Each stacked cell is at least as tall as its label, so a label that
    // wraps (Polish "Nazwa użytkownika") never runs into the next line. The
    // label is a ::before, so a hidden copy with its width and font measures
    // the height it needs.
    for (const cell of document.querySelectorAll<HTMLElement>("table.list [data-label]")) {
      if (!shown(cell)) continue;
      const before = getComputedStyle(cell, "::before");
      const probe = document.createElement("div");
      probe.textContent = cell.dataset.label ?? "";
      Object.assign(probe.style, {
        position: "absolute",
        visibility: "hidden",
        width: before.width,
        fontFamily: before.fontFamily,
        fontSize: before.fontSize,
        fontWeight: before.fontWeight,
        lineHeight: before.lineHeight,
        overflowWrap: "anywhere",
      });
      document.body.append(probe);
      const need = probe.getBoundingClientRect().height;
      probe.remove();
      if (cell.getBoundingClientRect().height + 0.5 < need) {
        out.push(`the label "${cell.dataset.label}" is taller than its cell`);
      }
    }
  }
  for (const d of document.querySelectorAll("dialog[open]")) {
    const r = d.getBoundingClientRect();
    if (r.left < 0 || r.top < 0 || r.right > vw || r.bottom > doc.clientHeight) out.push("an open dialog doesn't fit");
  }
  return out;
}

// check looks at the page as it is at each width.
async function check(page: Page, what: string, want: Want = {}) {
  for (const width of widths) {
    await page.setViewportSize({ width, height: 720 });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    expect(await page.evaluate(layoutProblems, want), `${what} at ${width} px`).toEqual([]);
  }
}

// A username of 64 characters, the maximum, to wrap.
function longName(prefix: string): string {
  return (uniqueName(prefix) + "-" + "w".repeat(64)).slice(0, 64);
}

for (const lang of ["en", "pl"] as Lang[]) {
  const w = words[lang];
  test.describe(`@narrow phone layouts (NAV §5.6), ${lang}`, () => {
    test.use({ locale: locales[lang] });

    test("pages without the bar", async ({ page, admin, browser }) => {
      expect(admin).toBeDefined();
      for (const [path, heading] of [
        ["/login", w.signIn],
        ["/signed-out", w.signedOut],
        ["/error?reason=redirect_uri", w.cantContinue],
        ["/no-such-page", w.notFound],
        ["/sign-out", w.signOutOfIam],
        ["/enroll#not-a-token", w.linkNotUsable],
      ] as const) {
        await page.goto(path);
        await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
        await check(page, path);
      }

      await signIn(page);
      const username = longName("narrow-enroll");
      const res = await page.request.post("/api/admin/users", { data: { username } });
      expect(res.status()).toBe(201);
      const url = new URL(((await res.json()) as { link: { url: string } }).link.url);
      const device = await freshContext(browser);
      try {
        const p = await device.newPage();
        await p.setViewportSize({ width: 320, height: 720 });
        await p.goto(url.pathname + url.hash);
        await expect(p.getByRole("heading", { name: w.register, level: 1 })).toBeVisible();
        await check(p, "enrollment");
        await p.getByRole("button", { name: w.create }).click();
        await expect(p.getByRole("heading", { name: w.registered, level: 1 })).toBeVisible();
        await check(p, "enrollment done");
      } finally {
        await device.close();
      }
    });

    test("an app's sign-in: the loopback notice and the second-passkey prompt", async ({ page, admin }) => {
      expect(admin).toBeDefined();
      await signIn(page);
      const client = await registerApp(page.request, { redirectURIs: [callback, "http://127.0.0.1/cb"] });
      await page.goto(authorizeURL(client, pkce().challenge, { redirect_uri: `${loopbackApp}/cb` }));
      await expect(page.getByText(w.asksToSignIn)).toBeVisible();
      await check(page, "the loopback notice");

      await page.goto(authorizeURL(client, pkce().challenge, { prompt: "login" }));
      await page.getByRole("button", { name: w.signInButton }).click();
      await expect(page.getByRole("heading", { name: w.addSecond, level: 1 })).toBeVisible();
      await check(page, "the second-passkey prompt");
    });

    test("My passkeys and the admin pages", async ({ page, admin, browser }) => {
      expect(admin).toBeDefined();
      await signIn(page);
      await check(page, "My passkeys", { bar: true });
      await page.getByRole("button", { name: w.rename }).click();
      await check(page, "My passkeys, renaming", { bar: true });

      // A long username and a link panel with its QR code.
      const username = longName("narrow-user");
      await page.goto("/admin/users");
      await page.getByLabel(w.newUsername).fill(username);
      await page.getByRole("button", { name: w.createUser }).click();
      await expect(page.getByRole("heading", { name: w.enrollmentLinkFor(username) })).toBeVisible();
      await check(page, "Users with a new link", { bar: true, stacked: true });

      // A client with a long redirect URI and roles; the user holds one.
      const client = await registerApp(page.request, {
        redirectURIs: [`${callback}/${"long-path-segment/".repeat(8)}end`],
        roles: ["reader", "a-rather-long-role-name-for-wrapping"],
      });
      await page.goto("/admin/clients");
      await expect(page.getByRole("link", { name: client })).toBeVisible();
      await check(page, "Clients", { bar: true, stacked: true });
      await page.getByRole("link", { name: client }).click();
      await expect(page.getByRole("heading", { name: client, level: 1 })).toBeVisible();
      await check(page, "a client", { bar: true });
      await page.getByRole("button", { name: w.renameRole("reader") }).click();
      await check(page, "a client, renaming a role", { bar: true });

      await page.goto("/admin/users");
      await page.getByRole("link", { name: username, exact: true }).click();
      await expect(page.getByRole("heading", { name: username, level: 1 })).toBeVisible();
      await page.getByLabel(w.description, { exact: true }).fill("Description ".repeat(20).trim());
      await page.getByRole("button", { name: w.saveDescription }).click();
      await page.getByLabel(w.roleToGrant).selectOption({ label: w.roleOn("reader", client) });
      await page.getByRole("button", { name: w.grantRole }).click();
      await expect(page.getByRole("status").first()).toContainText(w.nowHas("reader"));
      await check(page, "a user", { bar: true });

      // More than one page of entries (50), so the paging links show.
      const sub = Buffer.from(admin.userHandle, "base64url").toString();
      for (let i = 0; i < 51; i++) {
        const res = await page.request.put(`/api/admin/users/${sub}/description`, { data: { description: `narrow ${i}` } });
        expect(res.status()).toBe(204);
      }
      await page.goto("/admin/audit");
      await expect(page.getByRole("link", { name: w.olderEntries })).toBeVisible();
      await check(page, "the audit log", { bar: true, stacked: true });
      await page.getByRole("link", { name: w.olderEntries }).click();
      await expect(page.getByRole("link", { name: w.newestEntries })).toBeVisible();
      await check(page, "the audit log, older entries", { bar: true, stacked: true });
      // The worker's admin is shared by later tests: leave no description.
      expect((await page.request.put(`/api/admin/users/${sub}/description`, { data: { description: "" } })).status()).toBe(204);
    });

    test("confirmation dialogs", async ({ page, admin, browser }) => {
      expect(admin).toBeDefined();
      await signIn(page);
      // A user with two passkeys, so either can be removed.
      const user = await newUser(page, browser, { username: longName("narrow-two") });
      try {
        await user.page.goto("/passkeys");
        await addPasskey(user.page);

        await user.page.getByRole("button", { name: w.remove }).first().click();
        await expect(user.page.getByRole("dialog")).toBeVisible();
        await check(user.page, "My passkeys, removing", { bar: true });
        await user.page.getByRole("dialog").getByRole("button", { name: w.cancel }).click();

        await page.goto(`/admin/users/${user.sub}`);
        await page.getByRole("button", { name: w.remove }).first().click();
        await expect(page.getByRole("dialog")).toBeVisible();
        await check(page, "a user's passkey, removing", { bar: true });
      } finally {
        await user.context.close();
      }
    });
  });
}
