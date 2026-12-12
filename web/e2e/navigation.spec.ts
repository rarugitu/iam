// Navigation (prd/prd-navigation.md): home routing (NAV §5.1), the top bar
// (NAV §5.2, §5.7), signing out (NAV §5.4), Home links (NAV §5.5), the
// session end (NAV §5.9) and a revoked admin's open page (NAV §6).
import type { Page } from "@playwright/test";
import {
  authorizeURL,
  expect,
  freshContext,
  hold,
  newUser,
  pkce,
  registerApp,
  replay,
  session,
  signIn,
  test,
  uniqueName,
  routed,
} from "./fixtures";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

const notAdmin = "This needs the admin role on iam.";

type Me = { username: string; admin: boolean; session_ends_at: number };

async function me(page: Page): Promise<Me> {
  const res = await page.request.get("/api/me");
  expect(res.status()).toBe(200);
  return (await res.json()) as Me;
}

// newestAudit is the newest audit entry's sequence number (admin API).
async function newestAudit(page: Page): Promise<number> {
  const res = await page.request.get("/api/admin/audit");
  expect(res.status()).toBe(200);
  return ((await res.json()) as { entries: { seq: number }[] }).entries[0]!.seq;
}

test.describe("home (NAV §5.1)", () => {
  test("signed out, / opens the login page and leaves no history entry", async ({ page }) => {
    await page.goto("/signed-out");
    await page.goto("/");
    await expect(page).toHaveURL("/login");
    await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
    await expect(page.getByRole("button", { name: "Sign in with a passkey" })).not.toHaveAttribute("aria-disabled");
    // "/" replaced itself: Back returns to the page before it, not to "/"
    // (which would send the browser on to /login again).
    await page.goBack();
    await expect(page).toHaveURL("/signed-out");
  });

  test("signed in, / and a direct /login open My passkeys without a ceremony", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const begun: string[] = [];
    page.on("request", (r) => {
      if (new URL(r.url()).pathname === "/api/login/begin") begun.push(r.url());
    });

    await page.goto("/");
    await expect(page).toHaveURL("/passkeys");
    await expect(page.getByRole("heading", { name: "My passkeys", level: 1 })).toBeVisible();

    await page.goto("/signed-out");
    await page.goto("/login");
    await expect(page).toHaveURL("/passkeys");
    await expect(page.getByRole("heading", { name: "My passkeys", level: 1 })).toBeVisible();
    // /login replaced itself: Back returns to the page before it.
    await page.goBack();
    await expect(page).toHaveURL("/signed-out");
    expect(begun).toEqual([]);
  });

  test("an app's sign-in still asks for a passkey over a live session", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const client = await registerApp(page.request);
    await page.goto(authorizeURL(client, pkce().challenge, { prompt: "login" }));
    await expect(page).toHaveURL(/\/login\?request=[\w-]{43}$/);
    const button = page.getByRole("button", { name: "Sign in with a passkey" });
    await expect(button).toBeVisible();
    await expect(button).not.toHaveAttribute("aria-disabled");
    await expect(page).toHaveURL(/\/login\?request=/);
  });
});

test.describe("top bar (NAV §5.2, §5.7)", () => {
  test("on My passkeys and every admin page; in-app links move focus to the heading", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const { username } = await me(page);
    const banner = page.getByRole("banner");
    const nav = page.getByRole("navigation", { name: "Main" });
    const passkeysLink = nav.getByRole("link", { name: "My passkeys" });
    const adminLink = nav.getByRole("link", { name: "Admin" });

    await expect(banner).toContainText(username);
    await expect(passkeysLink).toHaveAttribute("aria-current", "page");
    await expect(adminLink).not.toHaveAttribute("aria-current");

    await adminLink.click();
    await expect(page).toHaveURL("/admin/users");
    await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeFocused();
    await expect(adminLink).toHaveAttribute("aria-current", "page");
    await expect(passkeysLink).not.toHaveAttribute("aria-current");

    await page.getByRole("navigation", { name: "Administration" }).getByRole("link", { name: "Clients and roles" }).click();
    await expect(page.getByRole("heading", { name: "Clients and roles", level: 1 })).toBeFocused();
    await expect(adminLink).toHaveAttribute("aria-current", "page");

    await page.goto("/admin/users");
    await page.getByRole("link", { name: username, exact: true }).click();
    await expect(page.getByRole("heading", { name: username, level: 1 })).toBeFocused();

    const client = await registerApp(page.request);
    for (const path of ["/admin/users", "/admin/clients", `/admin/clients/${client}`, "/admin/audit"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expect(banner).toBeVisible();
      await expect(adminLink).toHaveAttribute("aria-current", "page");
      // A full page load leaves focus alone.
      await expect(page.getByRole("heading", { level: 1 })).not.toBeFocused();
    }

    await banner.getByRole("link", { name: "iam" }).click();
    await expect(page).toHaveURL("/passkeys");
    await expect(page.getByRole("heading", { name: "My passkeys", level: 1 })).toBeFocused();
    await passkeysLink.click();
    await expect(page).toHaveURL("/passkeys");
  });

  test("a user without the admin role gets no Admin link", async ({ page, admin, browser }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const user = await newUser(page, browser);
    try {
      await user.page.goto("/passkeys");
      const nav = user.page.getByRole("navigation", { name: "Main" });
      await expect(nav.getByRole("link", { name: "My passkeys" })).toBeVisible();
      await expect(user.page.getByRole("banner")).toContainText(user.username);
      await expect(nav.getByRole("link", { name: "Admin" })).toHaveCount(0);
      // Typing the address anyway: the bar, and the server's refusal.
      await user.page.goto("/admin/users");
      await expect(user.page.getByRole("main").getByRole("alert")).toHaveText(notAdmin);
      await expect(nav.getByRole("link", { name: "Admin" })).toHaveCount(0);
    } finally {
      await user.context.close();
    }
  });

  test("pages that aren't My passkeys or admin pages have no bar", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const client = await registerApp(page.request);
    for (const path of [
      "/signed-out",
      "/error?reason=client",
      "/no-such-page",
      "/enroll#not-a-token",
      "/sign-out",
      authorizeURL(client, pkce().challenge, { prompt: "login" }),
    ]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expect(page.getByRole("banner")).toHaveCount(0);
      await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(0);
    }
  });
});

test.describe("sign out (NAV §5.4)", () => {
  test("Sign out in the bar ends the session at once and is audited", async ({ page, context, admin, browser }) => {
    expect(admin).toBeDefined();
    const sub = Buffer.from(admin.userHandle, "base64url").toString();
    await signIn(page);
    const before = await newestAudit(page);
    const cookie = (await session(context))!;

    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL("/signed-out");
    await expect(page.getByRole("heading", { name: "Signed out", level: 1 })).toBeVisible();
    expect(await session(context)).toBeUndefined();
    expect(await replay(browser, cookie)).toBe(401);

    await signIn(page);
    const res = await page.request.get("/api/admin/audit");
    const { entries } = (await res.json()) as {
      entries: { seq: number; actor: string; action: string; target: string; details: string }[];
    };
    // Other workers share the log: only this user's entries count.
    const ended = entries.filter((e) => e.seq > before && e.action === "session.ended" && e.target === sub);
    expect(ended).toEqual([expect.objectContaining({ actor: sub, target: sub, details: "reason=logout count=1" })]);
  });

  // A request the page still has in flight comes back 401 once the sign-out
  // has ended the session. That 401 must not send the browser to /login:
  // it goes to /signed-out (NAV §5.4), whichever answer arrives first.
  // Without the fix both orders end on /login in Chromium; Firefox and
  // WebKit keep the delayed /signed-out load in the first one, so there
  // only the second fails.
  test("Sign out reaches /signed-out when a page request gets its 401 after the logout answer", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const list = await hold(page, "GET", /^\/api\/passkeys$/);
    await page.reload();
    await list.arrived;
    // Keep the way to /signed-out open, so the 401 lands meanwhile.
    await page.route(
      (url) => url.pathname === "/signed-out",
      async (route) => {
        await new Promise((r) => setTimeout(r, 500));
        await route.continue().catch(() => {});
      },
    );
    const answered = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/logout");
    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    await answered;
    list.release();
    await expect(page.getByRole("heading", { name: "Signed out", level: 1 })).toBeVisible();
    await expect(page).toHaveURL("/signed-out");
  });

  test("Sign out reaches /signed-out when a page request gets its 401 before the logout answer", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const list = await hold(page, "GET", /^\/api\/passkeys$/);
    await page.reload();
    await list.arrived;
    // The server ends the session; the page hears of it first through the
    // held request's 401, and only a second later through the answer.
    await page.route("**/api/logout", async (route) => {
      const res = await route.fetch();
      const refused = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/passkeys" && r.status() === 401);
      list.release();
      await refused;
      await new Promise((r) => setTimeout(r, 1000));
      await route.fulfill({ response: res }).catch(() => {});
    });
    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("heading", { name: "Signed out", level: 1 })).toBeVisible();
    await expect(page).toHaveURL("/signed-out");
  });
});

test.describe("session end (NAV §5.9)", () => {
  test("My passkeys says when the session ends; admin pages don't", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const { session_ends_at } = await me(page);
    const end = new Date(session_ends_at * 1000).toISOString();
    const line = page.getByRole("main").getByText(/^Signed in until /);
    await expect(line).toBeVisible();
    await expect(line).toContainText("8 hours without activity signs you out sooner.");
    await expect(line.locator(`time[datetime="${end}"]`)).toBeVisible();

    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Admin" }).click();
    await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
    await expect(page.getByText(/Signed in until/)).toHaveCount(0);
  });
});

// NAV §6: the bar keeps its /api/me answer until a full page load, so a
// revoked admin's open page still shows Admin (NAV §11) - but the server
// refuses every admin request at once, and nothing changes.
test("a revoked admin's open admin page can't change or read anything", async ({ page, admin, browser }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const second = await newUser(page, browser, { admin: true });
  try {
    const p2 = second.page;
    await p2.goto("/admin/users");
    await expect(p2.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
    const adminLink = p2.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Admin" });
    await expect(adminLink).toBeVisible();

    expect((await page.request.delete(`/api/admin/users/${second.sub}/roles/iam/admin`)).status()).toBe(204);
    const before = await newestAudit(page);

    const victim = uniqueName("nav-evil");
    await p2.getByLabel("New user's username").fill(victim);
    await p2.getByRole("button", { name: "Create user" }).click();
    await expect(p2.getByRole("main").getByRole("alert")).toHaveText(notAdmin);
    await p2.getByRole("navigation", { name: "Administration" }).getByRole("link", { name: "Clients and roles" }).click();
    await expect(p2.getByRole("heading", { name: "Clients and roles", level: 1 })).toBeVisible();
    await expect(p2.getByRole("main").getByRole("alert")).toHaveText(notAdmin);
    await expect(adminLink).toBeVisible(); // stale, as NAV §11 accepts

    const users = (await (await page.request.get("/api/admin/users")).json()) as { users: { username: string }[] };
    expect(users.users.map((u) => u.username)).not.toContain(victim);
    // Nothing was recorded for the revoked admin (other workers share the
    // log, so only their entries count).
    const res = await page.request.get("/api/admin/audit");
    const { entries } = (await res.json()) as { entries: { seq: number; actor: string }[] };
    expect(entries.filter((e) => e.seq > before && e.actor === second.sub)).toEqual([]);
  } finally {
    await second.context.close();
  }
});

const home = (page: Page) => page.getByRole("link", { name: "Home", exact: true });

// path turns an absolute enrollment link into a path for page.goto.
function path(url: string): string {
  const u = new URL(url);
  return u.pathname + u.hash;
}

test.describe("Home link (NAV §5.5)", () => {
  test("every enrollment state ends with Home, which goes the right way", async ({ page, admin, browser }) => {
    expect(admin).toBeDefined();
    await signIn(page);
    const username = uniqueName("nav-home");
    const res = await page.request.post("/api/admin/users", { data: { username } });
    expect(res.status()).toBe(201);
    const { user, link } = (await res.json()) as { user: { sub: string }; link: { url: string } };

    const device = await freshContext(browser);
    try {
      const p = await device.newPage();
      const held = await hold(p, "POST", /^\/api\/enroll\/begin$/);
      await p.goto(path(link.url));
      await held.arrived;
      await expect(p.getByText("Checking your link…")).toBeVisible();
      await expect(home(p)).toBeVisible();
      held.release();

      await expect(p.getByRole("heading", { name: "Register a passkey", level: 1 })).toBeVisible();
      await expect(home(p)).toBeVisible();
      await p.getByRole("button", { name: "Create a passkey" }).click();
      await expect(p.getByRole("heading", { name: "Passkey registered", level: 1 })).toBeVisible();
      // Enrolling signed this browser in: home is My passkeys.
      await home(p).click();
      await expect(p).toHaveURL("/passkeys");

      const reissued = await page.request.post(`/api/admin/users/${user.sub}/link`, { data: {} });
      expect(reissued.ok()).toBe(true);
      await p.goto(path(((await reissued.json()) as { link: { url: string } }).link.url));
      await expect(p.getByRole("heading", { name: "Replace your passkeys", level: 1 })).toBeVisible();
      await expect(home(p)).toBeVisible();

      // Signed out, a bad link: home is the login page.
      await device.clearCookies();
      await p.goto("/signed-out");
      await p.goto("/enroll#not-a-token");
      await expect(p.getByRole("heading", { name: "Link not usable", level: 1 })).toBeVisible();
      await home(p).click();
      await expect(p).toHaveURL("/login");
    } finally {
      await device.close();
    }
  });

  test("error and not-found pages end with Home; signed out offers only Sign in again", async ({ page, admin }) => {
    expect(admin).toBeDefined();
    for (const p of ["/error?reason=client", "/no-such-page"]) {
      await page.goto(p);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await home(page).click();
      await expect(page).toHaveURL("/login");
    }
    // The app-error page keeps its advice.
    await page.goto("/error?reason=redirect_uri");
    await expect(page.getByText("Go back to the application and try again")).toBeVisible();

    await page.goto("/signed-out");
    await expect(page.getByRole("link")).toHaveText(["Sign in again"]);
    await page.getByRole("link", { name: "Sign in again" }).click();
    await expect(page).toHaveURL("/login");

    await signIn(page);
    await page.goto("/error?reason=expired");
    await home(page).click();
    await expect(page).toHaveURL("/passkeys");
    await page.goto("/no-such-page");
    await home(page).click();
    await expect(page).toHaveURL("/passkeys");
  });

  test("no Home on a direct /login, an app's sign-in, the second-passkey prompt or the logout confirmation", async ({
    page,
    admin,
  }) => {
    expect(admin).toBeDefined();
    await page.goto("/login");
    await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
    await expect(home(page)).toHaveCount(0);

    await signIn(page);
    await page.goto("/sign-out");
    await expect(page.getByRole("heading", { name: "Sign out of iam?", level: 1 })).toBeVisible();
    await expect(home(page)).toHaveCount(0);

    const client = await registerApp(page.request);
    await page.goto(authorizeURL(client, pkce().challenge, { prompt: "login" }));
    await expect(page).toHaveURL(/\/login\?request=/);
    await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
    await expect(home(page)).toHaveCount(0);
    // The E2E admins have one passkey: iam asks for a second before the app.
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await expect(page.getByRole("heading", { name: "Add a second passkey", level: 1 })).toBeVisible();
    await expect(home(page)).toHaveCount(0);
  });
});
