// RP-initiated logout pages (PRD §5.3, §5.7). M2.09 adds the full flow
// from an app (id_token_hint, post-logout redirect, state).
import { expect, session, test } from "./fixtures";

test("/logout without a hint asks first, then signs out", async ({ page, context, admin }) => {
  expect(admin).toBeDefined();
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Signed in" })).toBeVisible();

  await page.goto("/logout");
  await expect(page).toHaveURL("/sign-out");
  await expect(page.getByRole("heading", { name: "Sign out of iam?" })).toBeVisible();
  expect(await session(context)).toBeDefined();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL("/signed-out");
  await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
  expect(await session(context)).toBeUndefined();
});

test("/logout without a session goes straight to the signed-out page", async ({ page, context }) => {
  await page.goto("/logout?client_id=nope&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F&state=x");
  await expect(page).toHaveURL("/signed-out");
  await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
  expect(await session(context)).toBeUndefined();
});

// A form POST from another site carries no SameSite=Lax cookie; iam repeats
// it as a GET, which does, so the signed-in user still gets the
// confirmation page rather than a silent "signed out" (PRD §5.3).
test("a cross-site POST to /logout still finds the session", async ({ page, context, admin, baseURL }) => {
  expect(admin).toBeDefined();
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Signed in" })).toBeVisible();

  // about:blank is an opaque origin: the submission is cross-site.
  await page.goto("about:blank");
  await page.evaluate((action) => {
    const form = document.createElement("form");
    form.method = "POST";
    form.action = action;
    document.body.append(form);
    form.submit();
  }, `${baseURL}/logout`);
  await expect(page).toHaveURL("/sign-out");
  expect(await session(context)).toBeDefined();
});
