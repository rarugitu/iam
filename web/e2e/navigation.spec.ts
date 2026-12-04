// Navigation (prd/prd-navigation.md): home routing (NAV §5.1).
import { authorizeURL, expect, pkce, registerApp, signIn, test } from "./fixtures";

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
