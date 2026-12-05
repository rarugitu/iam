// The last active admin can't be disabled, deleted or lose the admin role
// (PRD §5.1, §5.7). Runs only in the solo project, against an iam whose
// one admin this test enrolls (e2e/iam.ts): on the main instance every
// worker has its own admin, so none is ever the last.
import { expect, freshContext, test, uniqueName } from "./fixtures";
import { cliWith, enrollLink, soloEnv, soloIssuer } from "./iam";

const refused = "The last active admin can't be disabled, deleted or lose the admin role.";

test("@solo the last active admin can't be disabled, deleted or lose the admin role", async ({ page, browser }) => {
  const username = uniqueName("solo");
  await page.goto(enrollLink(cliWith(soloEnv, "admin", "create", username), soloIssuer));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Passkey registered" })).toBeVisible();

  // This instance has no other admin: a retry would find the first try's
  // admin and could not test the rule.
  const users = (await (await page.request.get("/api/admin/users")).json()) as { users: { username: string }[] };
  expect(users.users.map((u) => u.username)).toEqual([username]);

  await page.goto("/admin/users");
  await page.getByRole("link", { name: username, exact: true }).click();
  await expect(page.getByRole("heading", { name: username, level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "Disable user" }).click();
  await expect(page.getByRole("alert")).toHaveText(refused);

  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: "Delete user" }).click();
  await expect(page.getByRole("alert")).toHaveText(refused);

  await page.getByRole("button", { name: "Revoke admin on iam" }).click();
  await expect(page.getByRole("alert")).toHaveText(refused);

  // Nothing changed: still active, still admin, still signed in.
  await page.reload();
  await expect(page.locator(".facts dd").first()).toHaveText("Active");
  await expect(page.getByRole("button", { name: "Revoke admin on iam" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Disable user" })).toBeVisible();

  // The same refusal in a Polish browser with this session (LANG §8).
  const polish = await freshContext(browser, {
    baseURL: soloIssuer,
    locale: "pl-PL",
    storageState: await page.context().storageState(),
  });
  try {
    const p = await polish.newPage();
    await p.goto(new URL(page.url()).pathname);
    await expect(p.getByRole("heading", { name: username, level: 1 })).toBeVisible();
    await p.getByRole("button", { name: "Wyłącz użytkownika" }).click();
    await expect(p.getByRole("alert")).toHaveText(
      "Ostatniego aktywnego administratora nie można wyłączyć, usunąć ani odebrać mu roli admin.",
    );
  } finally {
    await polish.close();
  }
});
