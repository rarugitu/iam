// Admin users (PRD §5.1, §5.2, §5.3, §5.7): create with link and QR (the
// QR decodes to the link), enroll through it, edit the description, disable
// (sessions end, login fails, no cookie), re-enable, end sessions, re-enroll
// link, delete (the user's session and passkey stop working), remove a passkey
// (not an active user's only one; the dialog says signed-in browsers stay
// signed in; the removed one no longer signs in); non-admins are refused. Admin clients and roles (PRD §5.4,
// §5.6, §5.7): register a client with its URIs, create, rename and delete
// roles, grant and revoke them on a user's page (tokens follow), delete
// the client; the built-in iam is read-only. The admin signs in with this slot's
// passkey; each test creates its own users through the admin UI.
import {
  afterLogout,
  callback,
  codeFlow,
  expect,
  freshContext,
  hold,
  replay,
  session,
  sessionCookie,
  signIn,
  test,
  uniqueName,
  verified,
  routed,
} from "./fixtures";
import type { BrowserContext, Locator, Page } from "@playwright/test";
import { decodeQRPath } from "./qr";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

// createUser creates a user in the admin UI and returns the enrollment
// link it shows, after checking the panel and its QR code.
async function createUser(page: Page, username: string): Promise<string> {
  await page.goto("/admin/users");
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  await page.getByLabel("New user's username").fill(username);
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("heading", { name: `Enrollment link for ${username}` })).toBeVisible();
  const qr = page.getByRole("img", { name: `QR code of the enrollment link for ${username}` });
  await expect(qr).toBeVisible();
  await expect(page.getByRole("link", { name: username, exact: true })).toBeVisible();
  const link = await page.getByLabel("Link", { exact: true }).inputValue();
  expect(link).toMatch(/^https:\/\/localhost:8443\/enroll#[A-Za-z0-9_-]{43}$/);
  expect(await qrText(qr), "the QR code carries the link").toBe(link);
  return link;
}

// qrText decodes the QR code an <svg> draws (src/pages/admin/Qr.tsx).
async function qrText(svg: Locator): Promise<string> {
  const viewBox = await svg.getAttribute("viewBox");
  const d = await svg.locator("path").getAttribute("d");
  return decodeQRPath(viewBox ?? "", d ?? "");
}

// enrollElsewhere registers the user's first passkey in a fresh browser,
// which ends signed in.
async function enrollElsewhere(context: BrowserContext, link: string, username: string): Promise<Page> {
  const page = await context.newPage();
  await page.goto(link);
  await expect(page.getByText(`Account: ${username}`)).toBeVisible();
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  return page;
}

async function openUser(page: Page, username: string) {
  await page.goto("/admin/users");
  await page.getByRole("link", { name: username, exact: true }).click();
  await expect(page.getByRole("heading", { name: username })).toBeVisible();
}

const passkeyRejected = "This passkey could not be verified. Use a passkey registered with iam.";

function statusOf(page: Page) {
  return page.locator(".facts dd").first();
}

test.beforeEach(async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
});

test("create a user, show the link with QR, and enroll through it", async ({ page, browser }) => {
  const username = uniqueName("adm-create");
  const link = await createUser(page, username);
  await expect(page.getByRole("status").first()).toHaveText(`${username} created.`);

  const other = await freshContext(browser);
  await enrollElsewhere(other, link, username);
  await other.close();

  await openUser(page, username);
  await expect(statusOf(page)).toHaveText("Active");
  await expect(page.getByRole("listitem")).toHaveCount(1);
});

test("an invalid or taken username shows the server's message", async ({ page }) => {
  const username = uniqueName("adm-taken");
  await createUser(page, username);
  await page.getByLabel("New user's username").fill(username);
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("alert")).toHaveText("That username is taken.");
  await page.getByLabel("New user's username").fill("Not Valid");
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("alert")).toContainText("A username is 1-64 characters");
});

test("edit the description", async ({ page }) => {
  const username = uniqueName("adm-desc");
  await createUser(page, username);
  await openUser(page, username);
  await expect(statusOf(page)).toHaveText("Invited");
  await page.getByLabel("Description").fill("Finance team, laptop only");
  await page.getByRole("button", { name: "Save description" }).click();
  await expect(page.getByRole("status").first()).toHaveText("Description saved.");
  await page.reload();
  await expect(page.getByLabel("Description")).toHaveValue("Finance team, laptop only");
  await page.goto("/admin/users");
  await expect(page.getByRole("row", { name: username })).toContainText("Finance team, laptop only");
});

test("another action keeps an unsaved description edit", async ({ page }) => {
  const username = uniqueName("adm-unsaved");
  await createUser(page, username);
  await openUser(page, username);
  await page.getByLabel("Description").fill("not saved yet");
  await page.getByRole("button", { name: "Disable user" }).click();
  await expect(statusOf(page)).toHaveText("Disabled");
  await expect(page.getByLabel("Description")).toHaveValue("not saved yet");
});

test("going straight from one user to another drops the first user's link", async ({ page }) => {
  const first = uniqueName("adm-first");
  const second = uniqueName("adm-second");
  await createUser(page, first);
  await createUser(page, second);
  // In-app links only, so all three history entries share one document.
  await page.getByRole("link", { name: second, exact: true }).click();
  await expect(page.getByRole("heading", { name: second, level: 1 })).toBeVisible();
  await page.getByRole("link", { name: "All users" }).click();
  await page.getByRole("link", { name: first, exact: true }).click();
  await expect(page.getByRole("heading", { name: first, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Issue enrollment link" }).click();
  await expect(page.getByRole("heading", { name: `Enrollment link for ${first}` })).toBeVisible();
  // Back two entries (users list, then the second user's page) in one step,
  // as the history menu does: the same route with another :sub.
  await page.evaluate(() => history.go(-2));
  await expect(page.getByRole("heading", { name: second, level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: /link for/ })).toBeHidden();
  await expect(page.getByLabel("Link", { exact: true })).toBeHidden();
});

test("disable ends the user's session and blocks login; re-enable lets them back", async ({ page, browser }) => {
  const username = uniqueName("adm-disable");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);

  await openUser(page, username);
  await page.getByRole("button", { name: "Disable user" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} disabled.`);
  await expect(statusOf(page)).toHaveText("Disabled");
  await expect(page.getByText("Disabled users can't get a link.")).toBeVisible();
  expect(await session(other)).toBeDefined(); // the cookie stays; its row is gone

  await userPage.goto("/passkeys");
  await expect(userPage).toHaveURL(/\/login$/);
  // Without the dead cookie, the refused login must not set a new one.
  await other.clearCookies({ name: sessionCookie });
  await userPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(userPage.getByRole("alert")).toHaveText("This account is not active. Ask an administrator.");
  expect(await session(other)).toBeUndefined();

  await page.getByRole("button", { name: "Re-enable user" }).click();
  await expect(statusOf(page)).toHaveText("Active");
  await signIn(userPage);
  await other.close();
});

test("end all sessions signs the user out", async ({ page, browser }) => {
  const username = uniqueName("adm-end");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);

  await openUser(page, username);
  await page.getByRole("button", { name: "End all sessions" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username}'s sessions ended.`);
  await userPage.goto("/passkeys");
  await expect(userPage).toHaveURL(/\/login$/);
  await other.close();
});

test("a re-enroll link, then deleting the user", async ({ page, browser }) => {
  const username = uniqueName("adm-reenroll");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);

  await openUser(page, username);
  await page.getByRole("button", { name: "Issue re-enroll link" }).click();
  await expect(page.getByRole("heading", { name: `Re-enroll link for ${username}` })).toBeVisible();
  const qr = page.getByRole("img", { name: `QR code of the re-enroll link for ${username}` });
  await expect(qr).toBeVisible();
  const reenrollLink = await page.getByLabel("Link", { exact: true }).inputValue();
  expect(reenrollLink).toMatch(/^https:\/\/localhost:8443\/enroll#[A-Za-z0-9_-]{43}$/);
  expect(reenrollLink).not.toBe(link);
  expect(await qrText(qr), "the QR code carries the link").toBe(reenrollLink);

  // An active user's only passkey can't be removed (PRD §5.1): the page
  // points to the re-enroll link instead.
  await expect(page.getByText(`This is ${username}'s only passkey, so it can't be removed.`)).toBeVisible();
  await expect(page.getByRole("button", { name: /^Remove passkey / })).toHaveCount(0);

  // Any other change hides the issued link.
  await page.getByRole("button", { name: "End all sessions" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username}'s sessions ended.`);
  await expect(page.getByRole("heading", { name: `Re-enroll link for ${username}` })).toBeHidden();

  // The user signs in again before the deletion.
  await signIn(userPage);
  expect((await userPage.request.get("/api/passkeys")).status()).toBe(200);

  page.once("dialog", (d) => d.dismiss());
  await page.getByRole("button", { name: "Delete user" }).click();
  await expect(page.getByRole("heading", { name: username })).toBeVisible();

  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: "Delete user" }).click();
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  await expect(page.getByRole("status").first()).toHaveText(`${username} deleted.`);
  await expect(page.getByRole("link", { name: username, exact: true })).toBeHidden();

  // The deleted user's session and passkey are gone with them (PRD §5.1).
  expect((await userPage.request.get("/api/passkeys")).status()).toBe(401);
  await other.clearCookies({ name: sessionCookie });
  await userPage.goto("/login");
  await userPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(userPage.getByRole("alert")).toHaveText(passkeyRejected);
  expect(await session(other)).toBeUndefined();
  await other.close();
});

test("removing a passkey asks first and signs the user out everywhere", async ({ page, browser }) => {
  const username = uniqueName("adm-rmkey");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);
  // A second passkey "on another device": the first leaves the virtual
  // authenticator, or excludeCredentials refuses.
  const [first] = await other.credentials.get();
  await other.credentials.delete(first!.id);
  await userPage.goto("/passkeys");
  await userPage.getByRole("button", { name: "Add a passkey" }).click();
  await expect(userPage.getByRole("status")).toHaveText("Passkey added.");

  await openUser(page, username);
  const removeButtons = page.getByRole("button", { name: /^Remove passkey / });
  await expect(removeButtons).toHaveCount(2);
  const dialog = page.getByRole("dialog", { name: `Remove the passkey "Passkey" of ${username}?` });

  // Cancel keeps both, and focus returns to the button.
  await removeButtons.first().click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(`${username} can no longer sign in with it.`);
  await expect(dialog).toContainText(
    `Every other browser signed in as ${username}, including on the device that holds it, is signed out; apps ` +
      "notice within 10 minutes.",
  );
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(removeButtons.first()).toBeFocused();
  await expect(removeButtons).toHaveCount(2);

  // Esc cancels too.
  await removeButtons.first().click();
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(removeButtons).toHaveCount(2);

  const userCookie = (await session(other))!;
  expect(await replay(browser, userCookie)).toBe(200);
  await removeButtons.first().click();
  await dialog.getByRole("button", { name: "Remove passkey" }).click();
  await expect(page.getByRole("status").first()).toHaveText("Passkey removed.");
  await expect(page.getByRole("heading", { name: "Passkeys", exact: true })).toBeFocused();
  // The other one is now the only one.
  await expect(removeButtons).toHaveCount(0);
  await expect(page.getByText(`This is ${username}'s only passkey, so it can't be removed.`)).toBeVisible();

  // PRD §5.2: the user's browser was signed out with the removal; a copy
  // of its cookie gets 401. The admin's session lives on.
  expect(await replay(browser, userCookie)).toBe(401);
  expect(await replay(browser, (await session(page.context()))!)).toBe(200);

  // The removed passkey (the first in the list: the enrolled one) no
  // longer signs in anywhere (PRD §5.2); the other one still does.
  const holder = await freshContext(browser);
  await holder.credentials.create(first!.rpId, first!);
  const holderPage = await holder.newPage();
  await holderPage.goto("/login");
  await holderPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(holderPage.getByRole("alert")).toHaveText(passkeyRejected);
  expect(await session(holder)).toBeUndefined();
  await holder.close();
  await other.clearCookies();
  await signIn(userPage);
  await other.close();
});

test("a disabled user's only passkey can be removed; re-enabling makes them invited", async ({ page, browser }) => {
  const username = uniqueName("adm-rmdis");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  await enrollElsewhere(other, link, username);
  await other.close();

  await openUser(page, username);
  await page.getByRole("button", { name: "Disable user" }).click();
  await expect(statusOf(page)).toHaveText("Disabled");
  await expect(page.getByText(`This is ${username}'s only passkey`)).toBeHidden();
  await page.getByRole("button", { name: "Remove passkey Passkey" }).click();
  const dialog = page.getByRole("dialog", { name: `Remove the passkey "Passkey" of ${username}?` });
  await expect(dialog).toContainText(
    `It is their only passkey: re-enabling ${username} then makes them invited, and they need a new enrollment link.`,
  );
  await expect(dialog).not.toContainText("is signed out");
  await dialog.getByRole("button", { name: "Remove passkey" }).click();
  await expect(page.getByText("No passkeys.")).toBeVisible();

  await page.getByRole("button", { name: "Re-enable user" }).click();
  await expect(statusOf(page)).toHaveText("Invited");
  await expect(page.getByRole("button", { name: "Issue enrollment link" })).toBeVisible();
});

test("a user without the admin role is refused", async ({ page, browser }) => {
  const username = uniqueName("adm-nonadmin");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);
  await userPage.goto("/admin/users");
  await expect(userPage.getByRole("alert")).toHaveText("This needs the admin role on iam.");
  await expect(userPage.getByRole("table")).toBeHidden();
  await other.close();
});

// slowReloads delays the admin pages' reload after each change (the
// clients list, which the client and user pages both fetch), as a loaded
// machine does. The status line must still mean the page is ready, so the
// next action right after it works: announced before the reload, the next
// click hit a busy button or the reload's late clearing wiped the next
// choice (seen in CI).
async function slowReloads(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/admin/clients",
    async (route) => {
      if (route.request().method() === "GET") {
        await new Promise((resolve) => setTimeout(resolve, 300));
      }
      await route.fallback();
    },
  );
}

// items is the text of a list's entries without their buttons' hidden
// labels.
function items(list: ReturnType<typeof section>) {
  return list.getByRole("listitem").getByRole("paragraph");
}

// createClient registers a client in the admin UI and opens its page.
async function createClient(page: Page, clientID: string) {
  await page.goto("/admin/clients");
  await expect(page.getByRole("heading", { name: "Clients and roles" })).toBeVisible();
  await page.getByLabel("New client's client_id").fill(clientID);
  await page.getByRole("button", { name: "Create client" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${clientID} created. Open it to add its redirect URIs and roles.`);
  await page.getByRole("link", { name: clientID, exact: true }).click();
  await expect(page.getByRole("heading", { name: clientID, level: 1 })).toBeVisible();
}

// addRole creates a role on the open client page.
async function addRole(page: Page, role: string) {
  await page.getByLabel("New role name").fill(role);
  await page.getByRole("button", { name: "Create role" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Role ${role} created.`);
}

function section(page: Page, heading: string) {
  return page.getByRole("region", { name: heading, exact: true });
}

test("register a client with redirect URIs, post-logout URIs and roles", async ({ page }) => {
  const client = uniqueName("adm-client");
  await createClient(page, client);
  await slowReloads(page);
  const redirects = section(page, "Redirect URIs");
  const postLogout = section(page, "Post-logout redirect URIs");
  const roles = section(page, "Roles");
  await expect(redirects.getByText("None.")).toBeVisible();

  // The server's rule is shown, and the typed URI stays for fixing.
  await page.getByLabel("New redirect URI", { exact: true }).fill("http://app.example.com/cb");
  await page.getByRole("button", { name: "Add redirect URI", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("A redirect URI must be an absolute https URI");
  await expect(page.getByLabel("New redirect URI", { exact: true })).toHaveValue("http://app.example.com/cb");

  for (const uri of ["https://app.example.com/cb", callback]) {
    await page.getByLabel("New redirect URI", { exact: true }).fill(uri);
    await page.getByRole("button", { name: "Add redirect URI", exact: true }).click();
    await expect(page.getByRole("status").first()).toHaveText(`${uri} added.`);
    await expect(page.getByLabel("New redirect URI", { exact: true })).toHaveValue("");
  }
  await expect(page.getByRole("alert")).toHaveText("");
  await page.getByLabel("New redirect URI", { exact: true }).fill(callback);
  await page.getByRole("button", { name: "Add redirect URI", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("That already exists.");

  await page.getByLabel("New post-logout redirect URI").fill(afterLogout);
  await page.getByRole("button", { name: "Add post-logout redirect URI" }).click();
  await expect(items(postLogout)).toHaveText([afterLogout]);

  await redirects.getByRole("button", { name: "Remove https://app.example.com/cb" }).click();
  await expect(page.getByRole("status").first()).toHaveText("https://app.example.com/cb removed.");
  await expect(page.getByRole("heading", { name: "Redirect URIs", exact: true })).toBeFocused();
  await expect(items(redirects)).toHaveText([callback]);

  // Roles: create, a bad name, rename (focus returns), delete with confirm.
  await addRole(page, "viewer");
  await addRole(page, "editor");
  await page.getByLabel("New role name").fill("Not Valid");
  await page.getByRole("button", { name: "Create role" }).click();
  await expect(page.getByRole("alert")).toContainText("A role name is 1-64 characters");
  await roles.getByRole("button", { name: "Rename role viewer" }).click();
  await page.getByLabel("New name for role viewer").fill("reader");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status").first()).toHaveText("Role viewer renamed to reader.");
  await expect(roles.getByRole("button", { name: "Rename role reader" })).toBeFocused();
  page.once("dialog", (d) => d.accept());
  await roles.getByRole("button", { name: "Delete role editor" }).click();
  await expect(page.getByRole("status").first()).toHaveText("Role editor deleted.");
  await expect(page.getByRole("heading", { name: "Roles", exact: true })).toBeFocused();
  await expect(items(roles)).toHaveText(["reader"]);

  // What the server stored, after a reload and in the list.
  await page.reload();
  await expect(items(redirects)).toHaveText([callback]);
  await expect(items(postLogout)).toHaveText([afterLogout]);
  await page.getByRole("link", { name: "All clients" }).click();
  await expect(page.getByRole("row", { name: client })).toContainText("reader");
});

test("an invalid or taken client_id shows the server's message", async ({ page }) => {
  const client = uniqueName("adm-taken");
  await createClient(page, client);
  await page.goto("/admin/clients");
  for (const [id, message] of [
    [client, "That already exists."],
    ["..", "A client_id is 1-64 characters"],
    ["My App", "A client_id is 1-64 characters"],
  ] as const) {
    await page.getByLabel("New client's client_id").fill(id);
    // Two cases share a message, so wait for this submit's answer.
    const answer = page.waitForResponse((r) => r.url().endsWith("/api/admin/clients") && r.request().method() === "POST");
    await page.getByRole("button", { name: "Create client" }).click();
    expect((await answer).status()).toBe(id === client ? 409 : 400);
    await expect(page.getByRole("alert")).toContainText(message);
  }
});

test("the built-in client iam is read-only", async ({ page }) => {
  await page.goto("/admin/clients");
  await expect(page.getByRole("row", { name: /^iam \(built-in\)/ })).toContainText("admin");
  // In the page, not the top bar's "iam" link and Sign out (NAV §5.2).
  const main = page.getByRole("main");
  await main.getByRole("link", { name: "iam", exact: true }).click();
  await expect(page.getByRole("heading", { name: "iam", level: 1 })).toBeVisible();
  await expect(page.getByText("Built-in client.")).toBeVisible();
  await expect(items(section(page, "Roles"))).toHaveText(["admin"]);
  await expect(main.getByRole("button")).toHaveCount(0);
  await expect(main.getByRole("textbox")).toHaveCount(0);
});

test("roles granted on a user's page reach the user's tokens; revoking removes them", async ({ page, browser }) => {
  const client = uniqueName("adm-app");
  await createClient(page, client);
  await page.getByLabel("New redirect URI", { exact: true }).fill(callback);
  await page.getByRole("button", { name: "Add redirect URI", exact: true }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${callback} added.`);
  await addRole(page, "viewer");
  await addRole(page, "editor");

  const username = uniqueName("adm-roles");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);

  await slowReloads(page);
  await openUser(page, username);
  const roles = section(page, "Roles");
  await expect(roles.getByText("No roles.")).toBeVisible();
  await page.getByLabel("Role to grant").selectOption({ label: `editor on ${client}` });
  await page.getByRole("button", { name: "Grant role" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} now has editor on ${client}.`);
  await page.getByLabel("Role to grant").selectOption({ label: `viewer on ${client}` });
  await page.getByRole("button", { name: "Grant role" }).click();
  await expect(items(roles)).toHaveText([`editor on ${client}`, `viewer on ${client}`]);
  // A held role is no longer offered; others still are.
  const choices = page.getByLabel("Role to grant").getByRole("option");
  await expect(choices.filter({ hasText: "admin on iam" })).toHaveCount(1);
  await expect(choices.filter({ hasText: ` on ${client}` })).toHaveCount(0);

  let tokens = await codeFlow(userPage, client, { login: false });
  expect((await verified(page.request, tokens.access_token)).claims.roles).toEqual(["editor", "viewer"]);

  await roles.getByRole("button", { name: `Revoke editor on ${client}` }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} no longer has editor on ${client}.`);
  await expect(roles.getByRole("listitem")).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Roles", exact: true })).toBeFocused();
  tokens = await codeFlow(userPage, client, { login: false });
  expect((await verified(page.request, tokens.id_token)).claims.roles).toEqual(["viewer"]);

  // The role's link leads to its client.
  await roles.getByRole("link", { name: client }).click();
  await expect(page.getByRole("heading", { name: client, level: 1 })).toBeVisible();
  await other.close();
});

test("admin on iam granted in the UI opens the administration at once", async ({ page, browser }) => {
  const username = uniqueName("adm-promote");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  const userPage = await enrollElsewhere(other, link, username);
  await userPage.goto("/admin/clients");
  await expect(userPage.getByRole("alert")).toHaveText("This needs the admin role on iam.");

  await openUser(page, username);
  await page.getByLabel("Role to grant").selectOption({ label: "admin on iam" });
  await page.getByRole("button", { name: "Grant role" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} now has admin on iam.`);
  await userPage.reload();
  await expect(userPage.getByRole("row", { name: /^iam \(built-in\)/ })).toBeVisible();

  await page.getByRole("button", { name: "Revoke admin on iam" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} no longer has admin on iam.`);
  await userPage.reload();
  await expect(userPage.getByRole("alert")).toHaveText("This needs the admin role on iam.");
  await other.close();
});

// Owner request: the users list puts a star after each admin's username,
// and only theirs. The star is CSS; screen readers get "Administrator"
// after the link, whose name stays the username.
test("the users list stars admins after their username", async ({ page }, testInfo) => {
  // This slot's admin, signed in by beforeEach (auth.setup.ts).
  const me = `e2e-admin-${testInfo.parallelIndex}`;
  const username = uniqueName("adm-star");
  await createUser(page, username);
  const rowOf = (name: string) =>
    page.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });

  const mine = rowOf(me).locator(".admin-mark");
  await expect(mine).toHaveText("Administrator");
  await expect(mine).toHaveAttribute("title", "Administrator");
  expect(await mine.evaluate((el) => el.previousElementSibling?.tagName)).toBe("A");
  expect(await mine.evaluate((el) => getComputedStyle(el, "::before").content)).toContain("✦");
  await expect(rowOf(username).locator(".admin-mark")).toHaveCount(0);

  // The star follows the role.
  await openUser(page, username);
  await page.getByLabel("Role to grant").selectOption({ label: "admin on iam" });
  await page.getByRole("button", { name: "Grant role" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} now has admin on iam.`);
  await page.goto("/admin/users");
  await expect(rowOf(username).locator(".admin-mark")).toHaveText("Administrator");

  await openUser(page, username);
  await page.getByRole("button", { name: "Revoke admin on iam" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} no longer has admin on iam.`);
  await page.goto("/admin/users");
  await expect(rowOf(username)).toBeVisible();
  await expect(rowOf(username).locator(".admin-mark")).toHaveCount(0);
});

test("delete a client", async ({ page }) => {
  const client = uniqueName("adm-delete");
  await createClient(page, client);
  page.once("dialog", (d) => d.dismiss());
  await page.getByRole("button", { name: "Delete client" }).click();
  await expect(page.getByRole("heading", { name: client, level: 1 })).toBeVisible();

  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: "Delete client" }).click();
  await expect(page.getByRole("heading", { name: "Clients and roles" })).toBeVisible();
  await expect(page.getByRole("status").first()).toHaveText(`${client} deleted.`);
  await expect(page.getByRole("link", { name: client, exact: true })).toBeHidden();
  await page.goto(`/admin/clients/${client}`);
  await expect(page.getByRole("heading", { name: "Client not found" })).toBeVisible();
});

test("granting a role keeps an issued link on screen", async ({ page }) => {
  const client = uniqueName("adm-keep");
  await createClient(page, client);
  await addRole(page, "viewer");
  const username = uniqueName("adm-keep");
  await createUser(page, username);
  await openUser(page, username);
  await page.getByRole("button", { name: "Issue enrollment link" }).click();
  const link = await page.getByLabel("Link", { exact: true }).inputValue();
  await page.getByLabel("Role to grant").selectOption({ label: `viewer on ${client}` });
  await page.getByRole("button", { name: "Grant role" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} now has viewer on ${client}.`);
  await expect(page.getByLabel("Link", { exact: true })).toHaveValue(link);
  await page.getByRole("button", { name: `Revoke viewer on ${client}` }).click();
  await expect(page.getByRole("status").first()).toHaveText(`${username} no longer has viewer on ${client}.`);
  await expect(page.getByLabel("Link", { exact: true })).toHaveValue(link);
});

// WCAG 2.4.3: a pressed button keeps focus while its request runs and
// ignores further presses, and a button replaced by its counterpart
// (Disable → Re-enable) hands focus over instead of dropping it.
test("admin buttons keep focus while their request runs", async ({ page }) => {
  const username = uniqueName("adm-busy");
  await createUser(page, username);
  await openUser(page, username);

  const disablePath = /^\/api\/admin\/users\/[^/]+\/disable$/;
  const disables: string[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && disablePath.test(new URL(r.url()).pathname)) disables.push(r.url());
  });
  const disabling = await hold(page, "POST", disablePath);
  const disable = page.getByRole("button", { name: "Disable user" });
  await disable.focus();
  await disable.press("Enter");
  await disabling.arrived;
  await expect(disable).toBeFocused();
  await expect(disable).toBeDisabled();
  await expect(page.getByRole("button", { name: "Delete user" })).toBeDisabled();
  await disable.press("Enter");
  disabling.release();
  await expect(page.getByRole("status").first()).toHaveText(`${username} disabled.`);
  const enable = page.getByRole("button", { name: "Re-enable user" });
  await expect(enable).toBeFocused();
  await expect(enable).toBeEnabled();
  await expect(statusOf(page)).toHaveText("Disabled");
  // The press while busy sent nothing (a second disable would also have
  // answered 409, already disabled).
  expect(disables).toHaveLength(1);
  await expect(page.getByRole("alert")).toHaveText("");
});
