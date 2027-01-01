// Loopback redirect URIs (PRD §5.4, RFC 8252 §8.6): iam can't tell which
// program on the user's device listens on a loopback port, so a request
// for one always runs a passkey ceremony, even with a live session, and
// the login page names the client and the redirect host; prompt=none gets
// login_required. The same client's https URI keeps SSO.
import {
  appRedirect,
  appSignIn,
  authorizeURL,
  callback,
  expect,
  loopbackApp,
  pkce,
  registerApp,
  signIn,
  test,
} from "./fixtures";
import { issuer } from "./iam";

test("a loopback redirect URI always asks for a passkey and names the app", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  // Registered without a port: any port matches (RFC 8252 §7.3).
  const client = await registerApp(page.request, { redirectURIs: [callback, "http://127.0.0.1/cb"] });
  const { challenge } = pkce();
  const loopbackCB = `${loopbackApp}/cb`;
  const host = new URL(loopbackApp).host; // 127.0.0.1:<port>
  const notice = page.getByText("asks you to sign in");

  // Signed in, yet the login page, naming the client and the host.
  await page.goto(authorizeURL(client, challenge, { redirect_uri: loopbackCB }));
  await expect(page).toHaveURL(/\/login\?request=[\w-]{43}$/);
  await expect(notice).toBeVisible();
  await expect(page.locator(".note strong")).toHaveText(client);
  await expect(page.locator(".note .mono")).toHaveText(host);
  await expect(page.getByText("Continue only if you just started that program.")).toBeVisible();

  // The ceremony sends the code to the loopback app.
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Add a second passkey" })).toBeVisible();
  await page.getByRole("button", { name: "Continue to app" }).click();
  await page.waitForURL((url) => url.origin === loopbackApp);
  let landed = new URL(page.url());
  expect(`${landed.origin}${landed.pathname}`).toBe(loopbackCB);
  expect(landed.searchParams.get("code")).toMatch(/^[\w-]{43}$/);
  expect(landed.searchParams.get("iss")).toBe(issuer);

  // No silent renewal for it: prompt=none answers login_required although
  // the session is brand new.
  await page.goto(authorizeURL(client, challenge, { redirect_uri: loopbackCB, prompt: "none" }));
  await page.waitForURL((url) => url.origin === loopbackApp);
  landed = new URL(page.url());
  expect(landed.searchParams.get("error")).toBe("login_required");
  expect(landed.searchParams.get("code")).toBeNull();

  // The same client's https URI keeps SSO, and the login page that
  // prompt=login opens for it has no loopback warning.
  landed = await appRedirect(page, () => page.goto(authorizeURL(client, challenge, { prompt: "none" })));
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  expect(landed.searchParams.get("code")).toMatch(/^[\w-]{43}$/);
  await page.goto(authorizeURL(client, challenge, { prompt: "login" }));
  await expect(page).toHaveURL(/\/login\?request=[\w-]{43}$/);
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  await expect(page.getByText("You are already signed in to iam, but this app wants you to confirm it with your passkey again.")).toBeVisible();
  await expect(page.locator(".note strong")).toHaveText(client);
  await expect(page.locator(".note .mono")).toHaveText(new URL(callback).host);
  await expect(page.getByText("Continue only if you just started that program.")).toHaveCount(0);

  // Without a session, the page says that is why (owner request).
  await page.context().clearCookies();
  await page.goto(authorizeURL(client, challenge));
  await expect(notice).toBeVisible();
  await expect(page.locator(".note strong")).toHaveText(client);
  await expect(
    page.getByText("This app uses iam for signing in, and you are not signed in to iam in this browser."),
  ).toBeVisible();
});
