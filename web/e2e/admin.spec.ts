// Admin users (PRD §5.1, §5.2, §5.3, §5.7): create with link and QR,
// enroll through it, edit the description, disable (sessions end, login
// fails), re-enable, end sessions, re-enroll link, remove a passkey,
// delete; non-admins are refused. The admin signs in with this slot's
// passkey; each test creates its own users through the admin UI.
import { expect, freshContext, session, signIn, test, uniqueName } from "./fixtures";
import type { BrowserContext, Page } from "@playwright/test";

// cspErrors collects CSP violations on the page (PRD §6), including the
// QR code's SVG.
function cspErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy|Content-Security-Policy/i.test(msg.text())) {
      errors.push(msg.text());
    }
  });
  return errors;
}

// createUser creates a user in the admin UI and returns the enrollment
// link it shows, after checking the panel and its QR code.
async function createUser(page: Page, username: string): Promise<string> {
  await page.goto("/admin/users");
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  await page.getByLabel("New user's username").fill(username);
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("heading", { name: `Enrollment link for ${username}` })).toBeVisible();
  await expect(page.getByRole("img", { name: `QR code of the enrollment link for ${username}` })).toBeVisible();
  await expect(page.getByRole("link", { name: username, exact: true })).toBeVisible();
  const link = await page.getByLabel("Link", { exact: true }).inputValue();
  expect(link).toMatch(/^https:\/\/localhost:8443\/enroll#[A-Za-z0-9_-]{43}$/);
  return link;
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

function statusOf(page: Page) {
  return page.locator(".facts dd").first();
}

test.beforeEach(async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
});

test("create a user, show the link with QR, and enroll through it", async ({ page, browser }) => {
  const errors = cspErrors(page);
  const username = uniqueName("adm-create");
  const link = await createUser(page, username);
  await expect(page.getByRole("status").first()).toHaveText(`${username} created.`);

  const other = await freshContext(browser);
  await enrollElsewhere(other, link, username);
  await other.close();

  await openUser(page, username);
  await expect(statusOf(page)).toHaveText("Active");
  await expect(page.getByRole("listitem")).toHaveCount(1);
  expect(errors).toEqual([]);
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
  await userPage.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(userPage.getByRole("alert")).toHaveText("This account is not active. Ask an administrator.");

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

test("a re-enroll link, then removing a passkey and deleting the user", async ({ page, browser }) => {
  const username = uniqueName("adm-reenroll");
  const link = await createUser(page, username);
  const other = await freshContext(browser);
  await enrollElsewhere(other, link, username);
  await other.close();

  await openUser(page, username);
  await page.getByRole("button", { name: "Issue re-enroll link" }).click();
  await expect(page.getByRole("heading", { name: `Re-enroll link for ${username}` })).toBeVisible();
  await expect(page.getByRole("img", { name: `QR code of the re-enroll link for ${username}` })).toBeVisible();

  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: /^Remove passkey / }).click();
  await expect(page.getByText("No passkeys.")).toBeVisible();
  // Any other change hides the issued link.
  await expect(page.getByRole("heading", { name: `Re-enroll link for ${username}` })).toBeHidden();

  page.once("dialog", (d) => d.dismiss());
  await page.getByRole("button", { name: "Delete user" }).click();
  await expect(page.getByRole("heading", { name: username })).toBeVisible();

  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: "Delete user" }).click();
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  await expect(page.getByRole("status").first()).toHaveText(`${username} deleted.`);
  await expect(page.getByRole("link", { name: username, exact: true })).toBeHidden();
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
