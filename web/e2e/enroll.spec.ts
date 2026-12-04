// Enrollment and re-enrollment links (PRD §5.1, §5.2).
import { expect, freshContext, replay, session, test, uniqueName } from "./fixtures";
import { createUser, reenroll } from "./iam";
import type { Page } from "@playwright/test";

const linkNotUsable = "This link is invalid or has expired. Ask an administrator for a new one.";

async function enroll(page: Page, link: string, username: string) {
  await page.goto(link);
  await expect(page.getByText(`Account: ${username}`)).toBeVisible();
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
}

async function expectLinkRejected(page: Page, link: string) {
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "Link not usable" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveText(linkNotUsable);
}

test("the link page shows the username and enrolling ends signed in", async ({ page, context }) => {
  const username = uniqueName("enroll");
  const link = createUser(username);
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "Register a passkey" })).toBeVisible();
  await expect(page.getByText(`Account: ${username}`)).toBeVisible();
  expect(await session(context)).toBeUndefined();

  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
  await expect(page.getByText(`Your passkey for ${username} is registered`)).toBeVisible();
  expect(await session(context)).toBeDefined();
  expect(await context.credentials.get()).toHaveLength(1);
});

test("a used link is rejected", async ({ page }) => {
  const username = uniqueName("reuse");
  const link = createUser(username);
  await enroll(page, link, username);
  await page.goto("/login");
  await expectLinkRejected(page, link);
});

test("issuing a new link makes the earlier one fail", async ({ page }) => {
  const username = uniqueName("reissue");
  const first = createUser(username);
  const second = reenroll(username);
  await expectLinkRejected(page, first);
  // Pasted into the same tab: only the fragment changes.
  await enroll(page, second, username);
});

test("a link that was never issued is rejected", async ({ page }) => {
  await expectLinkRejected(page, "/enroll#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
});

test("re-enrolling replaces the old passkeys and ends the old sessions", async ({ page, context, browser }) => {
  const username = uniqueName("reenroll");
  await enroll(page, createUser(username), username);
  const [old] = await context.credentials.get();
  expect(old).toBeDefined();
  const oldSession = (await session(context))!;
  expect(await replay(browser, oldSession)).toBe(200);

  // The user lost the device: an admin issues a re-enroll link, used on a
  // new device.
  const device = await freshContext(browser);
  try {
    const newPage = await device.newPage();
    await newPage.goto(reenroll(username));
    await expect(newPage.getByRole("heading", { name: "Replace your passkeys" })).toBeVisible();
    await expect(newPage.getByText(`Account: ${username}`)).toBeVisible();
    await newPage.getByRole("button", { name: "Create a passkey" }).click();
    await expect(newPage.getByRole("heading", { name: "Passkey registered" })).toBeVisible();

    // The new passkey signs in.
    await newPage.goto("/login");
    await newPage.getByRole("button", { name: "Sign in with a passkey" }).click();
    await expect(newPage.getByRole("heading", { name: "Signed in" })).toBeVisible();
  } finally {
    await device.close();
  }

  // The session the old passkey started is gone at iam (PRD §5.2).
  expect(await replay(browser, oldSession)).toBe(401);

  // The old passkey no longer signs in.
  await context.clearCookies();
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("This passkey could not be verified. Use a passkey registered with iam.");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(await session(context)).toBeUndefined();
});
