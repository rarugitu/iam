// My passkeys (PRD §5.2, §5.7): list, add (excludeCredentials), rename,
// remove, not the last one; the single-passkey nudge. Each test enrolls
// its own user, since the tests change passkeys.
import { expect, session, signIn, test, uniqueName, type Credential } from "./fixtures";
import type { BrowserContext, Page } from "@playwright/test";
import { createUser } from "./iam";

const nudge = "Add a second passkey.";
const onlyPasskey = "This is your only passkey. Add another one before you remove it.";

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
  await expect(page.getByText(`Signed in as ${username}`)).toBeVisible();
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
  await expect(page.getByText(`Signed in as ${username}`)).toBeVisible();

  const rows = page.getByRole("listitem");
  await expect(rows).toHaveCount(1);
  await expect(names(page)).toHaveText(["Passkey"]);
  await expect(rows.getByText(/^Added \w{3} \d{1,2}, \d{4}$/)).toBeVisible();
  await expect(page.getByText(nudge)).toBeVisible();
  await expect(page.getByText("on another device or a security key")).toBeVisible();
  await expect(page.getByText("Your only passkey can't be removed.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove Passkey" })).toBeDisabled();
});

test("the signed-in page links to My passkeys", async ({ page }) => {
  const username = await enroll(page, "link");
  await signIn(page);
  await page.getByRole("link", { name: "Manage your passkeys" }).click();
  await expect(page).toHaveURL("/passkeys");
  await expect(page.getByText(`Signed in as ${username}`)).toBeVisible();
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

test("remove one of two passkeys; the removed one no longer signs in", async ({ page, context }) => {
  const username = await enroll(page, "remove");
  await openMyPasskeys(page, username);
  const [first, second] = await addFromAnotherDevice(page, context);

  // Tell them apart: the new one is the second row.
  await page.getByRole("button", { name: "Rename Passkey" }).nth(1).click();
  await page.getByLabel("Passkey name").fill("Security key");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("Passkey renamed.");
  await expect(names(page)).toHaveText(["Passkey", "Security key"]);

  // Removing asks first, and doesn't claim the device is signed out
  // (PRD §5.3: sessions end only by sign-out, expiry or an admin).
  const dialog = page.getByRole("dialog", { name: "Remove Passkey?" });
  await page.getByRole("button", { name: "Remove Passkey" }).click();
  await expect(dialog).toContainText("You can no longer sign in with it.");
  await expect(dialog).toContainText(
    "Browsers already signed in, including on the device that holds it, stay signed in until you sign out there " +
      "or the session ends, which can take up to 7 days.",
  );
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(names(page)).toHaveText(["Passkey", "Security key"]);
  await page.getByRole("button", { name: "Remove Passkey" }).click();
  await dialog.getByRole("button", { name: "Remove passkey" }).click();
  await expect(page.getByRole("status")).toHaveText("Passkey removed.");
  await expect(names(page)).toHaveText(["Security key"]);
  await expect(page.getByText(nudge)).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove Security key" })).toBeDisabled();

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
  expect(await res.json()).toEqual({ error: onlyPasskey });

  await page.reload();
  await expect(page.getByRole("listitem")).toHaveCount(1);
});
