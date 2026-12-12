// Fresh registration ceremonies (PRD §5.2, M3.R6). The add-passkey and
// enrollment pages fetch their ceremony before the click, but the server
// keeps one only 5 min and the browser has one ceremony cookie, which a
// page in another tab replaces. A stale ceremony would make the device
// create a passkey that the server then refuses: an orphan on the device.
// So the page replaces a waiting ceremony after 4 min, drops it when
// another tab announces a ceremony (fetching a new one when shown or
// focused), and checks its age at the click.
// page.clock moves the page's time; iam's real clock doesn't move, so
// every test checks *which* challenge the device signed, not whether the
// server would still take the old one.
import {
  appRedirect,
  authorizeURL,
  callback,
  exchange,
  expect,
  freshContext,
  hold,
  pkce,
  registerApp,
  signIn,
  test,
  uniqueName,
  routed,
} from "./fixtures";
import type { Page } from "@playwright/test";
import { createUser } from "./iam";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

// track records the page's ceremony fetches from path: every request,
// and the challenge of every successful one, in order. Responses are read
// asynchronously, so poll `challenges` before comparing.
function track(page: Page, path: string): { requests: number; challenges: string[] } {
  tracked.push(page);
  const t = { requests: 0, challenges: [] as string[] };
  const ours = (url: string, method: string) => method === "POST" && new URL(url).pathname === path;
  page.on("request", (req) => {
    if (ours(req.url(), req.method())) {
      t.requests++;
    }
  });
  page.on("response", async (res) => {
    if (ours(res.url(), res.request().method()) && res.ok()) {
      const body = (await res.json()) as { options: { publicKey: { challenge: string } } };
      t.challenges.push(body.options.publicKey.challenge);
    }
  });
  return t;
}

// A page may begin a ceremony as the test ends (My passkeys begins a new
// one right after an add), and track would still be reading its response
// when the page closes; Playwright fails the test on that error. Those
// reads are not part of the test, so untrack drops the listener and
// ignores them: before a test closes a tracked page's context itself, and
// after each test for the pages still open. Errors during the test still
// fail it.
const tracked: Page[] = [];

async function untrack(page: Page): Promise<void> {
  await page.removeAllListeners("response", { behavior: "ignoreErrors" });
}

test.afterEach(async () => {
  for (const page of tracked.splice(0)) {
    if (!page.isClosed()) {
      await untrack(page);
    }
  }
});

// quiet gives a request the page might wrongly send time to show up, for
// tests that expect none.
const quiet = (page: Page) => page.waitForTimeout(300);

// announcements counts, in the page, the ceremony announcements (ceremony.ts)
// from other tabs and from the page itself (its counter is another channel
// object). It is created after the page's own channel, so once it has seen
// another tab's, the page has too.
async function announcements(page: Page): Promise<() => Promise<number>> {
  await page.evaluate(() => {
    const w = window as unknown as { seen: number };
    w.seen = 0;
    new BroadcastChannel("iam-ceremony").onmessage = () => w.seen++;
  });
  return () => page.evaluate(() => (window as unknown as { seen: number }).seen);
}

// signed returns, once the page posts to path, the challenge the device
// signed (from the credential's clientDataJSON).
async function signed(page: Page, path: string): Promise<string> {
  const req = await page.waitForRequest((r) => r.method() === "POST" && new URL(r.url()).pathname === path);
  const body = req.postDataJSON() as { credential: { response: { clientDataJSON: string } } };
  const clientData = JSON.parse(Buffer.from(body.credential.response.clientDataJSON, "base64url").toString()) as {
    challenge: string;
  };
  return clientData.challenge;
}

// enroll creates a user and registers their first passkey through the
// link page, which ends signed in.
async function enroll(page: Page): Promise<void> {
  await page.goto(createUser(uniqueName("fresh")));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
}

// leaveDevice removes the user's passkey from the virtual authenticator,
// as if the next one were added on another device (excludeCredentials
// would rightly refuse the same one).
async function leaveDevice(page: Page) {
  const [first] = await page.context().credentials.get();
  await page.context().credentials.delete(first!.id);
}

const dispatch = (page: Page, target: "window" | "document", type: string) =>
  page.evaluate(([t, e]) => (t === "window" ? window : document).dispatchEvent(new Event(e!)), [target, type]);

test("My passkeys replaces a prefetched ceremony after 4 minutes", async ({ page }) => {
  await page.clock.install();
  await enroll(page);
  const t = track(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await expect.poll(() => t.challenges.length).toBe(1);

  await page.clock.fastForward("03:50");
  await quiet(page);
  expect(t.requests).toBe(1); // still fresh
  await page.clock.fastForward("00:11");
  await expect.poll(() => t.challenges.length).toBe(2);

  await leaveDevice(page);
  const challenge = signed(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  expect(await challenge).toBe(t.challenges[1]);
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
  await expect.poll(() => t.challenges.length).toBe(3); // the next prefetch
});

// A sleeping laptop pauses timers, but not the wall clock: the click finds
// the ceremony too old and fetches a new one before creating the passkey.
test("My passkeys doesn't use a stale ceremony when the timer didn't fire", async ({ page }) => {
  await page.clock.install();
  await enroll(page);
  const t = track(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await expect.poll(() => t.challenges.length).toBe(1);

  const now = await page.evaluate(() => Date.now());
  await page.clock.setSystemTime(now + 4 * 60_000 + 1_000); // fires no timers
  expect(t.requests).toBe(1);

  await leaveDevice(page);
  const challenge = signed(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  const used = await challenge;
  await expect.poll(() => t.challenges.length).toBeGreaterThanOrEqual(2);
  expect(used).toBe(t.challenges[1]);
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
});

// A login page in another tab replaces the browser's one ceremony and says
// so. A click right away (as when the click itself brings the window back)
// fetches a new one first; showing or focusing the tab fetches one ahead
// of the click. Either way the add succeeds and leaves no passkey on the
// device that iam doesn't know. Headless browsers count every page as
// visible and focused and fire neither event on a tab switch, so the test
// fires them itself.
test("My passkeys drops a ceremony another tab replaced", async ({ page, context }) => {
  await enroll(page);
  const t = track(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await expect.poll(() => t.challenges.length).toBe(1);
  const seen = await announcements(page);

  const other = await context.newPage();
  await other.goto("/login");
  await expect.poll(seen).toBe(1);
  await quiet(page);
  expect(t.requests).toBe(1); // dropped, but fetched again only when needed

  await leaveDevice(page);
  let challenge = signed(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  const used = await challenge;
  await expect.poll(() => t.challenges.length).toBeGreaterThanOrEqual(2);
  expect(used).toBe(t.challenges[1]);
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
  await expect(page.getByRole("listitem")).toHaveCount(2);
  await expect.poll(() => t.challenges.length).toBe(3); // the next prefetch
  // The counter hears this page's announcements too: the login, the fetch
  // at the click and the next prefetch.
  let heard = 3;
  await expect.poll(seen).toBe(heard);

  for (const [target, type] of [
    ["document", "visibilitychange"],
    ["window", "focus"],
  ] as const) {
    const before = t.challenges.length;
    await other.reload();
    await expect.poll(seen).toBe(++heard);
    await dispatch(page, target, type);
    await expect.poll(() => t.challenges.length).toBe(before + 1);
    await expect.poll(seen).toBe(++heard);

    await leaveDevice(page);
    challenge = signed(page, "/api/passkeys/finish");
    await page.getByRole("button", { name: "Add a passkey" }).click();
    expect(await challenge).toBe(t.challenges[before]);
    await expect(page.getByRole("status")).toHaveText("Passkey added.");
    await expect.poll(() => t.challenges.length).toBe(before + 2);
    await expect.poll(seen).toBe(++heard);
  }
  await other.close();
});

// The click found no ceremony (replaced) and fetches one, but another tab
// begins one while that fetch runs: the server may have taken either last,
// so the page fetches again rather than risk an orphan.
test("My passkeys fetches again when another tab begins a ceremony during its fetch", async ({ page, context }) => {
  await enroll(page);
  const t = track(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await expect.poll(() => t.challenges.length).toBe(1);
  const seen = await announcements(page);
  const other = await context.newPage();
  await other.goto("/login");
  await expect.poll(seen).toBe(1);

  await leaveDevice(page);
  const held = await hold(page, "POST", /^\/api\/passkeys\/begin$/);
  const challenge = signed(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await held.arrived;
  await other.reload();
  await expect.poll(seen).toBe(2);
  held.release();
  const used = await challenge;
  await expect.poll(() => t.challenges.length).toBeGreaterThanOrEqual(3);
  expect(used).toBe(t.challenges[2]);
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
  await other.close();
});

// The login page is replaced the same way by an add page in another tab,
// and fetches a new ceremony at the click instead of failing. A signed-in
// user meets the login page in an app's prompt=login (iam's own login page
// sends them home, NAV §5.1).
test("the login page drops a ceremony another tab replaced", async ({ page, context }) => {
  await enroll(page); // an admin: it registers the app
  const client = await registerApp(page.request);
  const t = track(page, "/api/login/begin");
  await page.goto(authorizeURL(client, pkce().challenge, { prompt: "login" }));
  await expect(page).toHaveURL(/\/login\?request=/);
  await expect.poll(() => t.challenges.length).toBe(1);
  const seen = await announcements(page);

  const other = await context.newPage();
  await other.goto("/passkeys");
  await expect.poll(seen).toBe(1);

  const challenge = signed(page, "/api/login/finish");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  const used = await challenge;
  await expect.poll(() => t.challenges.length).toBeGreaterThanOrEqual(2);
  expect(used).toBe(t.challenges[1]);
  // Signed in: one passkey, so iam asks for a second before the app.
  await expect(page.getByRole("heading", { name: "Add a second passkey" })).toBeVisible();
  await other.close();
});

// Focus alone (the click that brings the window back fires it first) must
// not replace a fresh ceremony nobody else replaced: the click would then
// wait for a fetch and run outside the user gesture, which Safari refuses.
test("My passkeys keeps its fresh ceremony on a plain focus", async ({ page }) => {
  await enroll(page);
  const t = track(page, "/api/passkeys/begin");
  await page.goto("/passkeys");
  await expect.poll(() => t.challenges.length).toBe(1);

  await dispatch(page, "window", "focus");
  await dispatch(page, "document", "visibilitychange");
  await leaveDevice(page);
  const challenge = signed(page, "/api/passkeys/finish");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  expect(await challenge).toBe(t.challenges[0]);
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
});

test("the enrollment page replaces a stale ceremony, and stops once enrolled", async ({ page }) => {
  await page.clock.install();
  const t = track(page, "/api/enroll/begin");
  await page.goto(createUser(uniqueName("fresh")));
  await expect.poll(() => t.challenges.length).toBe(1);
  await page.clock.fastForward("04:01");
  await expect.poll(() => t.challenges.length).toBe(2);

  const challenge = signed(page, "/api/enroll/finish");
  await page.getByRole("button", { name: "Create a passkey" }).click();
  expect(await challenge).toBe(t.challenges[1]);
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();

  // The used link would only get a 404 now.
  await dispatch(page, "window", "focus");
  await page.clock.fastForward("05:00");
  await quiet(page);
  expect(t.requests).toBe(2);
});

test("the second-passkey prompt on app logins replaces a stale ceremony", async ({ page, admin, browser }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);

  const user = await freshContext(browser);
  const userPage = await user.newPage();
  await userPage.clock.install();
  await enroll(userPage);
  await user.clearCookies();

  const { verifier, challenge: pkceChallenge } = pkce();
  const t = track(userPage, "/api/passkeys/begin");
  await userPage.goto(authorizeURL(client, pkceChallenge));
  await userPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(userPage.getByRole("heading", { name: "Add a second passkey" })).toBeVisible();
  await expect.poll(() => t.challenges.length).toBe(1);
  await userPage.clock.fastForward("04:01");
  await expect.poll(() => t.challenges.length).toBe(2);

  await leaveDevice(userPage);
  const challenge = signed(userPage, "/api/passkeys/finish");
  const landed = await appRedirect(userPage, () =>
    userPage.getByRole("button", { name: "Add a second passkey" }).click(),
  );
  expect(await challenge).toBe(t.challenges[1]);
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  await exchange(page.request, client, landed.searchParams.get("code")!, verifier);
  await untrack(userPage);
  await user.close();
});
