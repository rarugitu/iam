// The authorization code flow from an app's point of view (PRD §5.4, §5.5):
// redirects, PKCE at /token, the tokens' claims, re-authentication and
// redirect safety. Protocol edge cases are Go table tests
// (internal/oidc); these prove the browser path end to end.
import {
  appRedirect,
  authorizeURL,
  callback,
  codeFlow,
  exchange,
  expect,
  grant,
  pkce,
  registerApp,
  rp,
  session,
  signIn,
  test,
  verified,
} from "./fixtures";
import { issuer } from "./iam";

test("code flow: code, state and iss; /token with the verifier; signed tokens with the §5.5 claims", async ({
  page,
  context,
  admin,
}) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request, { roles: ["reader"] });
  const other = await registerApp(page.request, { roles: ["writer"] });
  await context.clearCookies();

  // No session: /authorize sends the browser to iam's login page, which
  // resumes the request after the ceremony.
  const { verifier, challenge } = pkce();
  await page.goto(authorizeURL(client, challenge));
  await expect(page).toHaveURL(/\/login\?request=[\w-]{43}$/);
  const landed = await appRedirect(page, () => page.getByRole("button", { name: "Sign in with a passkey" }).click());
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  const params = landed.searchParams;
  expect([...params.keys()].sort()).toEqual(["code", "iss", "state"]);
  expect(params.get("code")).toMatch(/^[\w-]{43}$/);
  expect(params.get("state")).toBe("st-e2e");
  expect(params.get("iss")).toBe(issuer);
  expect(await session(context)).toBeDefined();

  // A wrong verifier: invalid_grant.
  const code = params.get("code")!;
  const wrong = await page.request.post("/token", {
    form: { grant_type: "authorization_code", code, redirect_uri: callback, client_id: client, code_verifier: pkce().verifier },
  });
  expect(wrong.status()).toBe(400);
  expect((await wrong.json()).error).toBe("invalid_grant");
  // The code was consumed by that attempt (single use): even the right
  // verifier fails now. Start over for the real exchange.
  const reused = await page.request.post("/token", {
    form: { grant_type: "authorization_code", code, redirect_uri: callback, client_id: client, code_verifier: verifier },
  });
  expect((await reused.json()).error).toBe("invalid_grant");

  const first = await codeFlow(page, client, { login: false });
  expect(first.token_type).toBe("Bearer");
  expect(first.scope).toBe("openid");
  expect(first.expires_in).toBe(600);

  // ID token: no profile scope, yet preferred_username; auth_time; nonce.
  const id = await verified(page.request, first.id_token);
  expect(id.header.typ).not.toBe("at+jwt");
  expect(id.header.kid).toBeTruthy();
  const sub = id.claims.sub as string;
  expect(id.claims).toMatchObject({
    iss: issuer,
    aud: client,
    nonce: "n-e2e",
    preferred_username: expect.stringMatching(/^e2e-admin-\d+$/),
    roles: [],
  });
  expect(id.claims.auth_time).toEqual(expect.any(Number));
  expect(sub).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

  // Access token: RFC 9068 header and claims.
  const access = await verified(page.request, first.access_token);
  expect(access.header.typ).toBe("at+jwt");
  expect(access.claims).toMatchObject({ iss: issuer, sub, aud: client, client_id: client, scope: "openid", roles: [] });
  expect(access.claims.jti).toEqual(expect.any(String));

  // A role change shows in the next token, and roles holds only this
  // client's roles: not the other app's, not admin on iam.
  await grant(page.request, sub, client, "reader");
  await grant(page.request, sub, other, "writer");
  const second = await codeFlow(page, client, { login: false });
  expect((await verified(page.request, second.id_token)).claims.roles).toEqual(["reader"]);
  expect((await verified(page.request, second.access_token)).claims.roles).toEqual(["reader"]);
  const third = await codeFlow(page, other, { login: false });
  expect((await verified(page.request, third.access_token)).claims.roles).toEqual(["writer"]);

  // /userinfo answers for the access token, never for the ID token.
  const info = await page.request.get("/userinfo", { headers: { Authorization: `Bearer ${second.access_token}` } });
  expect(info.status()).toBe(200);
  expect(await info.json()).toMatchObject({ sub, roles: ["reader"] });
  const refused = await page.request.get("/userinfo", { headers: { Authorization: `Bearer ${second.id_token}` } });
  expect(refused.status()).toBe(401);
});

test("plain PKCE is refused at the app's redirect URI", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);
  const { verifier } = pkce();
  const landed = await appRedirect(page, () => page.goto(authorizeURL(client, verifier, { code_challenge_method: "plain" })));
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
  const params = landed.searchParams;
  expect(params.get("error")).toBe("invalid_request");
  expect(params.get("code")).toBeNull();
  expect(params.get("state")).toBe("st-e2e");
  expect(params.get("iss")).toBe(issuer);
});

// prompt=login and max_age=0 run the passkey ceremony again although a
// session exists, and auth_time moves forward (PRD §5.4).
test("prompt=login and max_age=0 force a new ceremony and a later auth_time", async ({ page, context, admin }) => {
  await signIn(page);
  const client = await registerApp(page.request);
  const counter = async () => (await context.credentials.get({ id: admin.id }))[0]!.signCount;

  let tokens = await codeFlow(page, client, { login: false });
  let authTime = (await verified(page.request, tokens.id_token)).claims.auth_time as number;
  for (const extra of [{ prompt: "login" }, { max_age: "0" }]) {
    // auth_time has one-second resolution: let the clock pass it.
    await expect.poll(() => Math.floor(Date.now() / 1000)).toBeGreaterThan(authTime);
    const before = await counter();
    tokens = await codeFlow(page, client, { login: true, extra });
    expect(await counter(), "the authenticator signed again").toBe(before + 1);
    const next = (await verified(page.request, tokens.id_token)).claims.auth_time as number;
    expect(next, JSON.stringify(extra)).toBeGreaterThan(authTime);
    authTime = next;
  }

  // Without either, the session answers and auth_time stays.
  const before = await counter();
  tokens = await codeFlow(page, client, { login: false, extra: { max_age: "3600" } });
  expect(await counter()).toBe(before);
  expect((await verified(page.request, tokens.id_token)).claims.auth_time).toBe(authTime);
});

// An invalid client_id or redirect_uri shows iam's error page and never
// redirects anywhere (PRD §5.4), even with a live session and prompt=none.
test("redirect safety: unknown, near-miss and iam requests stay on iam's error page", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);
  const { challenge } = pkce();
  const offIssuer: string[] = [];
  page.on("request", (req) => {
    if (new URL(req.url()).origin !== issuer) {
      offIssuer.push(req.url());
    }
  });

  const cases: { name: string; extra: Record<string, string>; reason: string }[] = [
    ...[
      `${callback}/`,
      `${callback}?x=1`,
      `${rp}/CB`,
      `${callback}#f`,
      callback.replace("http:", "https:"),
      callback.replace("127.0.0.1", "localhost"),
      callback.replace("127.0.0.1", "127.0.0.2"),
      callback.replace("127.0.0.1", "[::1]"),
      "https://rp.test/cb",
      "https://evil.test/cb",
        ].map((uri) => ({ name: uri, extra: { redirect_uri: uri }, reason: "redirect_uri" })),
    { name: "unknown client", extra: { client_id: "no-such-app" }, reason: "client" },
    { name: "client_id=iam", extra: { client_id: "iam" }, reason: "client" },
  ];
  for (const { name, extra, reason } of cases) {
    for (const prompt of [{}, { prompt: "none" }]) {
      await page.goto(authorizeURL(client, challenge, { ...extra, ...prompt }));
      await expect(page, name).toHaveURL(`/error?reason=${reason}`);
      await expect(page.getByRole("heading", { name: "Can't continue" })).toBeVisible();
    }
  }
  expect(offIssuer).toEqual([]);

  // The registered URI itself does redirect: the cases above were refused
  // for their difference, not because the app can't be reached.
  const landed = await appRedirect(page, () => page.goto(authorizeURL(client, challenge)));
  expect(landed.href.startsWith(`${callback}?code=`)).toBe(true);
});

test("an exchange with another client's id or redirect URI fails", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request);
  const other = await registerApp(page.request);
  for (const form of [{ client_id: other }, { redirect_uri: `${callback}/` }]) {
    const { verifier, challenge } = pkce();
    const landed = await appRedirect(page, () => page.goto(authorizeURL(client, challenge)));
    const code = landed.searchParams.get("code")!;
    const res = await page.request.post("/token", {
      form: { grant_type: "authorization_code", code, redirect_uri: callback, client_id: client, code_verifier: verifier, ...form },
    });
    expect(res.status()).toBe(400);
    expect((await res.json()).error).toBe("invalid_grant");
    // Burned: the right request fails too.
    await expect(exchange(page.request, client, code, verifier)).rejects.toThrow();
  }
});
