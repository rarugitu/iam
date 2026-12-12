// My passkeys (PRD §5.2, §5.7): list, add (excludeCredentials), rename,
// remove, not the last one; the single-passkey nudge; focus never falls to
// the page body (WCAG 2.4.3). Each test enrolls its own user, since the
// tests change passkeys.
import { expect, freshContext, hold, replay, session, signIn, test, uniqueName, type Credential, routed } from "./fixtures";
import type { BrowserContext, Page } from "@playwright/test";
import { createUser } from "./iam";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

const nudge = "Add a second passkey.";

// enroll creates a user and registers their first passkey through the
// link page, which ends signed in. It returns the username.
async function enroll(page: Page, prefix: string): Promise<string> {
  const username = uniqueName(prefix);
  await page.goto(createUser(username));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  return username;
}

// names are the listed passkey names, oldest first. Each row has a name
// paragraph and an "Added <date>" one.
function names(page: Page) {
  return page.getByRole("listitem").getByRole("paragraph").filter({ hasNotText: /^Added / });
}

async function openMyPasskeys(page: Page, username: string) {
  await page.goto("/passkeys");
  await expect(page.getByRole("heading", { name: "My passkeys" })).toBeVisible();
  await expect(page.getByRole("main").getByText(`Signed in as ${username}`)).toBeVisible();
}

// addFromAnotherDevice adds a second passkey as if on another device: the
// current one leaves the virtual authenticator first, or excludeCredentials
// rightly refuses. It returns the first passkey, now out of the
// authenticator, and the new one.
async function addFromAnotherDevice(page: Page, context: BrowserContext): Promise<[Credential, Credential]> {
  const [first] = await context.credentials.get();
  expect(first).toBeDefined();
  await context.credentials.delete(first!.id);
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
  const [second] = await context.credentials.get();
  expect(second?.id).not.toBe(first!.id);
  return [first!, second!];
}

test("a user with one passkey is nudged to add another and can't remove it", async ({ page }) => {
  const username = await enroll(page, "nudge");
  // Enrollment's last page leads here with the same nudge.
  await page.getByRole("link", { name: "Add a second passkey" }).click();
  await expect(page).toHaveURL("/passkeys");
  await expect(page.getByRole("heading", { name: "My passkeys" })).toBeVisible();
  await expect(page.getByRole("main").getByText(`Signed in as ${username}`)).toBeVisible();

  const rows = page.getByRole("listitem");
  await expect(rows).toHaveCount(1);
  await expect(names(page)).toHaveText(["Passkey"]);
  await expect(rows.getByText(/^Added \w{3} \d{1,2}, \d{4}$/)).toBeVisible();
  await expect(page.getByText(nudge)).toBeVisible();
  await expect(page.getByText("on another device or a security key")).toBeVisible();
  await expect(page.getByText("Your only passkey can't be removed.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove Passkey" })).toBeDisabled();
});

test("signing in on iam opens My passkeys (NAV §5.1)", async ({ page }) => {
  const username = await enroll(page, "link");
  await signIn(page);
  await expect(page).toHaveURL("/passkeys");
  await expect(page.getByRole("main").getByText(`Signed in as ${username}`)).toBeVisible();
});

test("without a session, My passkeys sends you to sign in", async ({ page, context }) => {
  expect(await session(context)).toBeUndefined();
  await page.goto("/passkeys");
  await expect(page).toHaveURL("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("add a second passkey on another device; it signs in and the nudge goes", async ({ page, context }) => {
  const username = await enroll(page, "add");
  await openMyPasskeys(page, username);
  await expect(page.getByText(nudge)).toBeVisible();

  const [first, second] = await addFromAnotherDevice(page, context);
  await expect(names(page)).toHaveText(["Passkey", "Passkey"]);
  await expect(page.getByText(nudge)).toBeHidden();
  for (const remove of await page.getByRole("button", { name: /^Remove / }).all()) {
    await expect(remove).toBeEnabled();
  }

  // The new passkey signs in on its own.
  await context.clearCookies();
  await signIn(page);
  // And so does the first one.
  await context.credentials.delete(second.id);
  await context.credentials.create(first.rpId, first);
  await context.clearCookies();
  await signIn(page);
});

test("adding a passkey the authenticator already holds is refused (excludeCredentials)", async ({ page, context }) => {
  const username = await enroll(page, "exclude");
  await openMyPasskeys(page, username);
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("This passkey is already registered.");
  await expect(page.getByRole("listitem")).toHaveCount(1);
  await expect(page.getByText(nudge)).toBeVisible();

  // A fresh ceremony is ready after the failure: on "another device" the
  // next attempt works.
  await addFromAnotherDevice(page, context);
  await expect(page.getByRole("alert")).toHaveText("");
  await expect(page.getByRole("listitem")).toHaveCount(2);
});

test("Add a passkey keeps focus while it waits, and ignores a second press", async ({ page, context }) => {
  const username = await enroll(page, "busy");
  await openMyPasskeys(page, username);
  // Another device, as in addFromAnotherDevice.
  const [first] = await context.credentials.get();
  await context.credentials.delete(first!.id);

  const finish = await hold(page, "POST", /^\/api\/passkeys\/finish$/);
  const add = page.getByRole("button", { name: "Add a passkey" });
  await add.focus();
  await add.press("Enter");
  await finish.arrived;
  const waiting = page.getByRole("button", { name: "Waiting for your passkey…" });
  await expect(waiting).toBeFocused();
  await expect(waiting).toBeDisabled();
  await expect(page.getByRole("button", { name: "Rename Passkey" })).toBeDisabled();
  // A second ceremony would add a third credential to the authenticator.
  await waiting.press("Enter");
  await waiting.press(" ");
  finish.release();
  await expect(page.getByRole("status")).toHaveText("Passkey added.");
  await expect(add).toBeFocused();
  await expect(add).toBeEnabled();
  await expect(page.getByRole("listitem")).toHaveCount(2);
  expect(await context.credentials.get()).toHaveLength(1);
});

test("rename a passkey; an empty or blank name is rejected", async ({ page }) => {
  const username = await enroll(page, "rename");
  await openMyPasskeys(page, username);

  await page.getByRole("button", { name: "Rename Passkey" }).click();
  const name = page.getByLabel("Passkey name");
  await expect(name).toBeFocused();
  await expect(name).toHaveValue("Passkey");

  for (const blank of ["", "   "]) {
    await name.fill(blank);
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("alert")).toHaveText("A passkey name is 1-64 characters, without control or invisible characters.");
    await expect(name).toBeVisible();
  }

  // Cancel keeps the old name.
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Rename Passkey" })).toBeFocused();
  await expect(names(page)).toHaveText(["Passkey"]);

  // Saved names are trimmed.
  await page.getByRole("button", { name: "Rename Passkey" }).click();
  await name.fill("  Work laptop  ");
  await name.press("Enter");
  await expect(page.getByRole("status")).toHaveText("Passkey renamed.");
  await expect(page.getByRole("alert")).toHaveText("");
  await expect(page.getByRole("button", { name: "Rename Work laptop" })).toBeFocused();

  await page.reload();
  await expect(names(page)).toHaveText(["Work laptop"]);
});

test("remove one of two passkeys; the removed one no longer signs in", async ({ page, context, browser }) => {
  const username = await enroll(page, "remove");
  await openMyPasskeys(page, username);
  const [first, second] = await addFromAnotherDevice(page, context);

  // The lost device: another browser holding the first passkey, signed in.
  const lost = await freshContext(browser);
  await lost.credentials.create(first.rpId, first);
  await signIn(await lost.newPage());
  const lostCookie = (await session(lost))!;
  expect(await replay(browser, lostCookie)).toBe(200);
  await lost.close();

  // Tell them apart: the new one is the second row.
  await page.getByRole("button", { name: "Rename Passkey" }).nth(1).click();
  await page.getByLabel("Passkey name").fill("Security key");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("Passkey renamed.");
  await expect(names(page)).toHaveText(["Passkey", "Security key"]);

  // Removing asks first, and says it signs out every other browser
  // (PRD §5.2).
  const dialog = page.getByRole("dialog", { name: "Remove Passkey?" });
  const remove = page.getByRole("button", { name: "Remove Passkey" });
  await remove.click();
  await expect(dialog).toContainText("You can no longer sign in with it.");
  await expect(dialog).toContainText(
    "Every other browser where you are signed in, including on the device that holds it, is signed out; apps " +
      "there notice within 10 minutes. This browser stays signed in.",
  );
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(remove).toBeFocused();
  await expect(names(page)).toHaveText(["Passkey", "Security key"]);

  // While the removal runs, the pressed button keeps focus and ignores
  // presses; once its passkey is gone, focus is on the list's heading.
  const removal = await hold(page, "DELETE", /^\/api\/passkeys\/\d+$/);
  await remove.click();
  await dialog.getByRole("button", { name: "Remove passkey" }).click();
  await removal.arrived;
  await expect(dialog).toBeHidden();
  await expect(remove).toBeFocused();
  await expect(remove).toBeDisabled();
  await expect(page.getByRole("button", { name: "Add a passkey" })).toBeDisabled();
  await remove.press("Enter");
  await expect(dialog).toBeHidden();
  removal.release();
  await expect(page.getByRole("status")).toHaveText("Passkey removed.");
  await expect(names(page)).toHaveText(["Security key"]);
  await expect(page.getByRole("heading", { name: "Your passkeys" })).toBeFocused();
  await expect(page.getByText(nudge)).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove Security key" })).toBeDisabled();

  // PRD §5.2: the lost device's session ended with the removal; a copy of
  // its cookie gets 401. This browser's session lives on.
  expect(await replay(browser, lostCookie)).toBe(401);
  expect(await replay(browser, (await session(context))!)).toBe(200);
  await page.reload();
  await expect(names(page)).toHaveText(["Security key"]);

  // The first passkey, back in the authenticator alone, is no longer
  // accepted.
  await context.credentials.delete(second.id);
  await context.credentials.create(first.rpId, first);
  await context.clearCookies();
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("This passkey could not be verified. Use a passkey registered with iam.");
  expect(await session(context)).toBeUndefined();
});

test("the last passkey can't be removed in the UI or the API", async ({ page }) => {
  const username = await enroll(page, "last");
  await openMyPasskeys(page, username);
  await expect(page.getByRole("button", { name: "Remove Passkey" })).toBeDisabled();

  // page.request shares the page's cookies, so this is the user's session.
  const list = (await (await page.request.get("/api/passkeys")).json()) as { passkeys: { id: number }[] };
  expect(list.passkeys).toHaveLength(1);
  const res = await page.request.delete(`/api/passkeys/${list.passkeys[0]!.id}`);
  expect(res.status()).toBe(409);
  expect(await res.json()).toEqual({ error: "last_passkey" });

  await page.reload();
  await expect(page.getByRole("listitem")).toHaveCount(1);
});
