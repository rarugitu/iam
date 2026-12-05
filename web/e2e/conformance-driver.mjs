// Answers the OpenID conformance suite's browser steps for iam (PRD §9; see
// the oidc-conformance skill). The suite's own HtmlUnit browser can't do
// WebAuthn, so this Playwright driver visits the URLs each running test
// asks for, signs in with a passkey held by Playwright's virtual
// authenticator, and uploads screenshots of iam's error pages. iam itself
// has no test-only login: the driver uses only the CLI, the admin API and
// the real UI. test/conformance/run.sh starts it.
//
//   node web/e2e/conformance-driver.mjs bootstrap   enroll the admin, register the clients
//   node web/e2e/conformance-driver.mjs             answer the suite until killed
//
// Environment: CONFORMANCE_SERVER (suite base URL, trailing slash),
// CONFORMANCE_ISSUER (iam issuer as the browser and suite see it),
// CONFORMANCE_IAM_CLI (command prefix that runs the iam CLI next to the
// server, e.g. `docker compose ... exec -T iam /iam`; bootstrap only).
import { chromium, request } from "@playwright/test";
import { execSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const suite = process.env.CONFORMANCE_SERVER ?? "https://localhost.emobix.co.uk:8443/";
const issuer = process.env.CONFORMANCE_ISSUER ?? "https://iam.test:9443";
const rpId = new URL(issuer).hostname;
const username = "conformance";
const credentialFile = resolve(import.meta.dirname, "../playwright/.auth/conformance.json");

// The clients in test/conformance/iam.json and the suite's callback for
// alias "iam". The query variant is the suite's AddRedirectUriQuerySuffix
// (oidcc-redirect-uri-query-OK), which must match exactly (PRD §5.4).
const clients = ["conformance-1", "conformance-2"];
const callback = `${suite}test/a/iam/callback`;
const redirectURIs = [callback, `${callback}?dummy1=lorem&dummy2=ipsum`];

// How long one visited URL may take to reach the suite's callback or an
// iam error page, including passkey logins on the way.
const visitTimeout = 60_000;

const log = (...args) => console.log(new Date().toISOString(), "driver:", ...args);

// The browser must use the issuer origin exactly (WebAuthn origin, RP ID),
// and the suite's public host name; both are published on this machine.
const browser = await chromium.launch({
  args: [`--host-resolver-rules=MAP ${rpId} 127.0.0.1, MAP ${new URL(suite).hostname} 127.0.0.1`],
  handleSIGTERM: false,
  handleSIGINT: false,
});
// run.sh stops the driver with SIGTERM; Playwright's own handler would
// close the browser but leave the polling loop running.
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => browser.close().finally(() => process.exit(0)));
}

// The driver selects by English text, so its browser is English whatever
// the machine's language (LANG §5.1, §8).
async function newContext() {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US" });
  await context.credentials.install();
  return context;
}

// bootstrap enrolls the conformance admin through the CLI's enrollment
// link and the real UI (re-enrolling if the user already exists), saves
// its passkey, and registers the suite's clients with the admin API.
async function bootstrap() {
  const cli = process.env.CONFORMANCE_IAM_CLI;
  if (!cli) {
    throw new Error("CONFORMANCE_IAM_CLI is not set");
  }
  const run = (cmd) => execSync(`${cli} ${cmd}`, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  let link;
  try {
    link = run(`admin create ${username}`);
  } catch {
    link = run(`admin reenroll ${username}`);
  }
  if (!link.startsWith(`${issuer}/enroll#`)) {
    throw new Error("the CLI did not print an enrollment link");
  }
  const context = await newContext();
  const page = await context.newPage();
  await page.goto(link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await page.getByRole("heading", { name: "Passkey registered" }).waitFor();
  const [credential] = await context.credentials.get({ rpId });
  mkdirSync(dirname(credentialFile), { recursive: true });
  writeFileSync(credentialFile, JSON.stringify(credential));

  // context.request shares the new session cookie; without Origin or
  // Sec-Fetch-Site it passes CrossOriginProtection like any non-browser
  // client. 409 means it is already there (a re-run against the same DB).
  const api = context.request;
  const check = async (res, ok) => {
    const r = await res;
    if (r.status() !== ok && r.status() !== 409) {
      throw new Error(`${r.url()}: ${r.status()} ${await r.text()}`);
    }
  };
  for (const client of clients) {
    await check(api.post(`${issuer}/api/admin/clients`, { data: { client_id: client } }), 201);
    for (const uri of redirectURIs) {
      await check(api.post(`${issuer}/api/admin/clients/${client}/redirect_uris`, { data: { uri } }), 204);
    }
  }
  await context.close();
  log(`enrolled ${username}, registered ${clients.join(", ")}`);
}

// The suite's runner API (CONFORMANCE_DEV_MODE: no token).
const suiteAPI = await request.newContext({ baseURL: suite, ignoreHTTPSErrors: true });

async function getJSON(path) {
  const res = await suiteAPI.get(path);
  if (!res.ok()) {
    throw new Error(`GET ${path}: ${res.status()}`);
  }
  return res.json();
}

// signCount tracks the virtual authenticator's counter across contexts, so
// iam never sees it go backwards (PRD §5.2 logs that).
let saved;

function seedCredential(context) {
  return context.credentials.create(saved.rpId, saved);
}

async function closeTest(id, t) {
  const [now] = await t.context.credentials.get({ id: saved.id }).catch(() => []);
  if (now && now.signCount > saved.signCount) {
    saved = now;
    writeFileSync(credentialFile, JSON.stringify(saved));
  }
  await t.context.close();
  log(`test ${id} finished`);
}

// visit opens url in the test's own context (so prompt=none sees a session
// only if this test made one) and follows it until the suite's callback
// page reports the submission, or iam shows its error page.
async function visit(t, { url, method }) {
  const page = await t.context.newPage();
  if (method === "POST") {
    // Like the suite's own "Visit URL" button: a form built from the query.
    const target = new URL(url);
    await page.setContent("<form method=post></form>");
    await page.evaluate(
      ([action, params]) => {
        const form = document.forms[0];
        form.action = action;
        for (const [name, value] of params) {
          const input = form.appendChild(document.createElement("input"));
          input.type = "hidden";
          input.name = name;
          input.value = value;
        }
        form.submit();
      },
      [target.origin + target.pathname, [...target.searchParams]],
    );
  } else {
    await page.goto(url);
  }
  const deadline = Date.now() + visitTimeout;
  while (Date.now() < deadline) {
    const at = new URL(page.url());
    if (at.origin === issuer && at.pathname === "/login") {
      const button = page.getByRole("button", { name: "Sign in with a passkey" });
      await button.waitFor();
      // oidcc-prompt-login and max_age want proof that iam asked again.
      t.shot = await page.screenshot({ fullPage: true });
      await button.click();
      // A user with one passkey is first asked to add another (PRD §5.2).
      const onward = page.getByRole("button", { name: "Continue to app" });
      const away = (u) => !(u.origin === issuer && u.pathname === "/login");
      await Promise.race([page.waitForURL(away, { timeout: 30_000 }), onward.waitFor({ timeout: 30_000 })]);
      if (await onward.isVisible()) {
        await onward.click();
        await page.waitForURL(away, { timeout: 30_000 });
      }
      log("signed in");
      continue;
    }
    if (at.origin === issuer && at.pathname === "/error") {
      await page.getByRole("heading").first().waitFor();
      t.shot = await page.screenshot({ fullPage: true });
      log(`iam error page: ${at.searchParams.get("reason")}`);
      return;
    }
    if (page.url().startsWith(`${suite}test/`)) {
      // A hidden span the callback page adds once it has posted the result.
      await page.locator("#submission_complete").waitFor({ state: "attached", timeout: 30_000 });
      await page.close();
      log("callback submitted");
      return;
    }
    await page.waitForTimeout(250);
  }
  log(`timed out at ${page.url().split("?")[0]}`);
}

// uploadScreenshots answers the test's image placeholders (an iam page the
// suite can't see: an error page, or the login page on a forced
// re-authentication) with the last such page this test's browser showed.
async function uploadScreenshots(id, t) {
  const images = await getJSON(`api/log/${encodeURIComponent(id)}/images`);
  for (const { upload } of images) {
    if (!upload || t.uploaded.has(upload) || !t.shot) {
      continue;
    }
    t.uploaded.add(upload);
    const png = t.shot;
    const res = await suiteAPI.post(`api/log/${encodeURIComponent(id)}/images/${encodeURIComponent(upload)}`, {
      headers: { "Content-Type": "text/plain" },
      data: `data:image/png;base64,${png.toString("base64")}`,
    });
    log(`uploaded screenshot for ${id}/${upload}: ${res.status()}`);
  }
}

async function answer() {
  saved = JSON.parse(readFileSync(credentialFile, "utf8"));
  const tests = new Map(); // test ID → { context, done, uploaded, shot }
  log(`answering ${suite} for ${issuer}`);
  for (;;) {
    try {
      const running = new Set(await getJSON("api/runner/running"));
      for (const [id, t] of tests) {
        if (!running.has(id)) {
          tests.delete(id);
          await closeTest(id, t);
        }
      }
      for (const id of running) {
        const browserState = await getJSON(`api/runner/browser/${encodeURIComponent(id)}`);
        const urls = entries(browserState.urlsWithMethod, browserState.urls);
        const visited = new Set(entries(browserState.visitedUrlsWithMethod, browserState.visited).map((e) => e.url));
        let t = tests.get(id);
        for (const entry of urls) {
          if (visited.has(entry.url) || t?.done.has(entry.url)) {
            continue;
          }
          if (!t) {
            const context = await newContext();
            await seedCredential(context);
            t = { context, done: new Set(), uploaded: new Set(), shot: undefined };
            tests.set(id, t);
          }
          t.done.add(entry.url);
          const res = await suiteAPI.post(`api/runner/browser/${encodeURIComponent(id)}/visit`, {
            params: { url: entry.url },
          });
          log(`test ${id}: visiting ${entry.method} ${entry.url.split("?")[0]} (${res.status()})`);
          await visit(t, entry).catch((err) => log(`test ${id}: ${err.message}`));
        }
        if (t) {
          await uploadScreenshots(id, t);
        }
      }
    } catch (err) {
      log(err.message);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

// entries normalizes the suite's URL lists like its own log-detail.js:
// urlsWithMethod when present, else plain GET URLs.
function entries(withMethod, plain) {
  if (Array.isArray(withMethod) && withMethod.length > 0) {
    return withMethod.map((e) => (typeof e === "string" ? { url: e, method: "GET" } : { url: e.url, method: e.method || "GET" }));
  }
  return (Array.isArray(plain) ? plain : []).map((url) => ({ url, method: "GET" }));
}

if (process.argv[2] === "bootstrap") {
  await bootstrap();
  await browser.close();
  await suiteAPI.dispose();
} else {
  await answer();
}
