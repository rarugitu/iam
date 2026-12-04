// RP-initiated logout (PRD §5.3, §5.7): iam's own pages, and the flow
// from an app with id_token_hint, post_logout_redirect_uri and state.
import { afterLogout, appRedirect, codeFlow, expect, registerApp, replay, session, signIn, test } from "./fixtures";
import { issuer } from "./iam";

test("/logout without a hint asks first, then signs out", async ({ page, context, admin, browser }) => {
  expect(admin).toBeDefined();
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Signed in" })).toBeVisible();
  const cookie = (await session(context))!;
  expect(await replay(browser, cookie)).toBe(200);

  await page.goto("/logout");
  await expect(page).toHaveURL("/sign-out");
  await expect(page.getByRole("heading", { name: "Sign out of iam?" })).toBeVisible();
  expect(await session(context)).toBeDefined();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL("/signed-out");
  await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
  expect(await session(context)).toBeUndefined();
  // The session ended at iam, not just in this browser: a copy of the old
  // cookie is refused (PRD §5.3).
  expect(await replay(browser, cookie)).toBe(401);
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

// An app's logout: signs in through the app, then sends the browser to
// /logout as an RP would.
test.describe("from an app", () => {
  async function signedInApp(page: Parameters<typeof signIn>[0]) {
    await signIn(page);
    const client = await registerApp(page.request, { postLogoutURIs: [afterLogout] });
    const tokens = await codeFlow(page, client, { login: false });
    return { client, idToken: tokens.id_token };
  }

  const logoutURL = (q: Record<string, string>) => "/logout?" + new URLSearchParams(q).toString();

  test("a matching id_token_hint ends the session at once and returns with state", async ({ page, context, admin }) => {
    expect(admin).toBeDefined();
    const { idToken } = await signedInApp(page);
    const landed = await appRedirect(page, () =>
      page.goto(logoutURL({ id_token_hint: idToken, post_logout_redirect_uri: afterLogout, state: "bye-1" })),
    );
    expect(landed.href).toBe(`${afterLogout}?state=bye-1`);
    expect(await session(context)).toBeUndefined();
  });

  test("without a hint iam asks first, then returns to the app with state", async ({ page, context, admin }) => {
    expect(admin).toBeDefined();
    const { client } = await signedInApp(page);
    await page.goto(logoutURL({ client_id: client, post_logout_redirect_uri: afterLogout, state: "bye-2" }));
    await expect(page).toHaveURL(/\/sign-out\?/);
    await expect(page.getByRole("heading", { name: "Sign out of iam?" })).toBeVisible();
    expect(await session(context)).toBeDefined();
    const landed = await appRedirect(page, () => page.getByRole("button", { name: "Sign out" }).click());
    expect(landed.href).toBe(`${afterLogout}?state=bye-2`);
    expect(await session(context)).toBeUndefined();
  });

  test("an unregistered or near-miss post-logout URI ends at iam's signed-out page", async ({ page, context, admin }) => {
    expect(admin).toBeDefined();
    const offIssuer: string[] = [];
    page.on("request", (req) => {
      if (new URL(req.url()).origin !== issuer) {
        offIssuer.push(req.url());
      }
    });
    // Post-logout URIs match exactly: on loopback the port counts too.
    const otherPort = afterLogout.replace(/:(\d+)\//, (_, port) => `:${Number(port) === 9 ? 10 : 9}/`);
    for (const uri of [`${afterLogout}/`, `${afterLogout}?x=1`, otherPort, "https://evil.test/bye"]) {
      const { idToken } = await signedInApp(page);
      offIssuer.length = 0; // signing in to the app visited it
      await page.goto(logoutURL({ id_token_hint: idToken, post_logout_redirect_uri: uri, state: "bye-3" }));
      await expect(page, uri).toHaveURL("/signed-out");
      await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
      expect(await session(context)).toBeUndefined();
      expect(offIssuer).toEqual([]);
    }
  });
});
