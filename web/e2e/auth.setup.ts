// Enrolls one admin per parallel slot through the CLI and the real UI
// (PRD §5.2 "First admin") and saves its passkey for the spec projects.
import { mkdirSync, writeFileSync } from "node:fs";
import { adminFile, expect, freshContext, test as setup } from "./fixtures";
import { authDir, createUser, rpId } from "./iam";

setup("enroll an admin per worker", async ({ browser }, testInfo) => {
  mkdirSync(authDir, { recursive: true });
  for (let i = 0; i < testInfo.config.workers; i++) {
    const username = `e2e-admin-${i}`;
    const link = createUser(username);
    const context = await freshContext(browser);
    const page = await context.newPage();
    await page.goto(link);
    await expect(page.getByText(`Account: ${username}`)).toBeVisible();
    await page.getByRole("button", { name: "Create a passkey" }).click();
    await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();
    const credentials = await context.credentials.get({ rpId });
    expect(credentials).toHaveLength(1);
    writeFileSync(adminFile(i), JSON.stringify(credentials[0]));
    await context.close();
  }
});
