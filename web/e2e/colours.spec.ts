// Colour schemes (NAV §5.8, PRD §7): the system theme picks light or dark,
// an open page switches at once without a reload, the new parts meet
// WCAG 2.2 AA contrast in both, and the QR code stays dark on white.
import type { Page } from "@playwright/test";
import { expect, signIn, test, uniqueName } from "./fixtures";

const schemes = ["light", "dark"] as const;

// rgb parses a computed colour ("rgb(1, 2, 3)" or "#rrggbb").
function rgb(colour: string): [number, number, number] {
  const hex = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(colour.trim());
  if (hex) return [1, 2, 3].map((i) => parseInt(hex[i]!, 16)) as [number, number, number];
  const m = /^rgba?\((\d+)[ ,]+(\d+)[ ,]+(\d+)/.exec(colour.trim());
  if (!m) throw new Error(`can't read colour ${JSON.stringify(colour)}`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

// contrast is the WCAG 2.2 contrast ratio of two colours.
function contrast(a: string, b: string): number {
  const lum = (c: string) => {
    const [r, g, b2] = rgb(c).map((v) => {
      const s = v / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    }) as [number, number, number];
    return 0.2126 * r + 0.7152 * g + 0.0722 * b2;
  };
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

// look reads computed colours: [selector, property, pseudo-element?].
async function look(page: Page, probes: Record<string, [string, string, string?]>): Promise<Record<string, string>> {
  return page.evaluate((probes) => {
    const out: Record<string, string> = {};
    for (const [name, [sel, prop, pseudo]] of Object.entries(probes)) {
      const el = document.querySelector(sel);
      if (!el) throw new Error(`no ${sel}`);
      out[name] = getComputedStyle(el, pseudo).getPropertyValue(prop);
    }
    out.focus = getComputedStyle(document.documentElement).getPropertyValue("--focus");
    return out;
  }, probes);
}

const barProbes: Record<string, [string, string, string?]> = {
  page: ["body", "background-color"],
  card: [".card", "background-color"],
  heading: [".card h1", "color"],
  bar: ["header.topbar", "background-color"],
  home: ["header.topbar .home", "color"],
  link: ["header.topbar nav a", "color"],
  username: ["header.topbar .username", "color"],
  signOut: ["header.topbar button", "color"],
  sessionEnd: [".session-end", "color"],
  button: ["main button:not(.secondary)", "background-color"],
  buttonText: ["main button:not(.secondary)", "color"],
};

const bareProbes: Record<string, [string, string, string?]> = {
  page: ["body", "background-color"],
  card: [".card", "background-color"],
  heading: [".card h1", "color"],
  error: [".card .error", "color"],
  homeLink: [".button-link", "color"],
  homeBorder: [".button-link", "border-top-color"],
};

test("light and dark follow the system and switch on the spot", async ({ page, context, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  await expect(page.locator(".session-end")).toBeVisible();
  const bare = await context.newPage();
  await bare.goto("/enroll#not-a-token");
  await expect(bare.getByRole("heading", { name: "Link not usable" })).toBeVisible();

  for (const p of [page, bare]) {
    await p.emulateMedia({ colorScheme: "light" });
    await p.evaluate(() => ((window as unknown as { sameDocument: boolean }).sameDocument = true));
  }
  const light = [await look(page, barProbes), await look(bare, bareProbes)];
  for (const p of [page, bare]) await p.emulateMedia({ colorScheme: "dark" });
  const dark = [await look(page, barProbes), await look(bare, bareProbes)];
  for (const p of [page, bare]) await p.emulateMedia({ colorScheme: "light" });
  const again = [await look(page, barProbes), await look(bare, bareProbes)];

  for (const i of [0, 1]) {
    for (const key of Object.keys(light[i]!)) {
      expect(dark[i]![key], `${key} changes in dark mode`).not.toBe(light[i]![key]);
    }
    expect(again[i], "back to light").toEqual(light[i]);
  }
  for (const p of [page, bare]) {
    expect(await p.evaluate(() => (window as unknown as { sameDocument?: boolean }).sameDocument)).toBe(true);
  }
});

for (const scheme of schemes) {
  test(`the new parts meet AA contrast in ${scheme} mode`, async ({ page, context, admin }) => {
    expect(admin).toBeDefined();
    await page.emulateMedia({ colorScheme: scheme });
    await signIn(page);
    await expect(page.locator(".session-end")).toBeVisible();
    const c = await look(page, barProbes);
    for (const key of ["home", "link", "username", "signOut"]) {
      expect(contrast(c[key]!, c.bar!), `${key} on the bar`).toBeGreaterThanOrEqual(4.5);
    }
    expect(contrast(c.sessionEnd!, c.card!), "session end on the card").toBeGreaterThanOrEqual(4.5);
    expect(contrast(c.buttonText!, c.button!), "button text").toBeGreaterThanOrEqual(4.5);
    expect(contrast(c.focus!, c.bar!), "focus ring on the bar").toBeGreaterThanOrEqual(3);
    expect(contrast(c.focus!, c.card!), "focus ring on the card").toBeGreaterThanOrEqual(3);

    const bare = await context.newPage();
    await bare.emulateMedia({ colorScheme: scheme });
    await bare.goto("/enroll#not-a-token");
    await expect(bare.getByRole("heading", { name: "Link not usable" })).toBeVisible();
    const b = await look(bare, bareProbes);
    expect(contrast(b.homeLink!, b.card!), "Home on the card").toBeGreaterThanOrEqual(4.5);
    expect(contrast(b.homeBorder!, b.card!), "Home's border").toBeGreaterThanOrEqual(3);

    // The stacked tables' labels (NAV §5.6) on a phone.
    await page.setViewportSize({ width: 320, height: 720 });
    await page.goto("/admin/users");
    await expect(page.getByRole("row").nth(1)).toBeVisible();
    const t = await look(page, {
      card: [".card", "background-color"],
      label: [".list td[data-label]", "color", "::before"],
    });
    expect(contrast(t.label!, t.card!), "table labels").toBeGreaterThanOrEqual(4.5);
  });
}

test("the QR code stays dark on white in both modes", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const username = uniqueName("colour-qr");
  await page.goto("/admin/users");
  await page.getByLabel("New user's username").fill(username);
  await page.getByRole("button", { name: "Create user" }).click();
  const qr = page.getByRole("img", { name: `QR code of the enrollment link for ${username}` });
  await expect(qr).toBeVisible();
  for (const scheme of schemes) {
    await page.emulateMedia({ colorScheme: scheme });
    const fills = await qr.evaluate((svg) => [
      getComputedStyle(svg.querySelector("rect")!).fill,
      getComputedStyle(svg.querySelector("path")!).fill,
    ]);
    expect(fills, scheme).toEqual(["rgb(255, 255, 255)", "rgb(0, 0, 0)"]);
  }
});
