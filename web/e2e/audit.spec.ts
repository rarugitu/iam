// Admin audit log viewer (PRD §5.7, §5.8): the chain-verification status
// with what it can't detect, entries newest first with usernames, and
// paging. Workers share one iam, so the log grows while a test runs:
// assertions find their own entries instead of assuming positions. A
// broken chain is covered by Go tests (internal/api/admin_audit_test.go),
// since tampering with the shared database would break every other test.
import { expect, signIn, test, uniqueName } from "./fixtures";
import type { APIRequestContext, Page } from "@playwright/test";

test.beforeEach(async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
});

// createUser creates a user through the admin API and returns its sub.
async function createUser(request: APIRequestContext, username: string): Promise<string> {
  const res = await request.post("/api/admin/users", { data: { username } });
  expect(res.status()).toBe(201);
  return ((await res.json()) as { user: { sub: string } }).user.sub;
}

function cspErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy|Content-Security-Policy/i.test(msg.text())) {
      errors.push(msg.text());
    }
  });
  return errors;
}

type AuditPage = { entries: { seq: number; details: string }[]; next: number };

// findEntry pages through the audit API, newest first, to the entry with
// these details and returns its number.
async function findEntry(request: APIRequestContext, details: string): Promise<number> {
  let path = "/api/admin/audit";
  for (;;) {
    const page = (await (await request.get(path)).json()) as AuditPage;
    const found = page.entries.find((e) => e.details === details);
    if (found) return found.seq;
    expect(page.next, `no entry with ${details}`).toBeGreaterThan(0);
    path = `/api/admin/audit?before=${page.next}`;
  }
}

// firstSeq is the entry number in the table's first row.
async function firstSeq(page: Page): Promise<number> {
  return Number(await page.getByRole("row").nth(1).getByRole("rowheader").textContent());
}

test("the audit log shows the verified chain and the newest entries with names", async ({ page }) => {
  const errors = cspErrors(page);
  const username = uniqueName("aud-user");
  await createUser(page.request, username);

  await page.goto("/admin/users");
  await page.getByRole("navigation", { name: "Administration" }).getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("heading", { name: "Audit log", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Audit log" })).toHaveAttribute("aria-current", "page");

  const status = page.getByRole("status");
  await expect(status).toHaveText(/^Verified: entries 1 to \d+ are intact\.$/);
  await expect(page.locator("dd.mono")).toHaveText(/^[0-9a-f]{64}$/);
  await expect(page.getByText("Verification can't detect:")).toBeVisible();
  await expect(page.getByText(/Removal of the newest entries/)).toBeVisible();
  await expect(page.getByText(/someone who holds the master key/)).toBeVisible();
  await expect(page.getByText(/Until the next daily full verification/)).toBeVisible();
  // Nothing in a fresh test database is a year old, so nothing is pruned.
  await expect(page.getByText(/were deleted after the one-year retention period/)).toHaveCount(0);

  // The creation names the admin as actor and the new user as target.
  // Other workers append meanwhile, so open the page that starts with it.
  const seq = await findEntry(page.request, `username=${username}`);
  await page.goto(`/admin/audit?before=${seq + 1}`);
  const row = page.getByRole("row").nth(1);
  await expect(row.getByRole("rowheader")).toHaveText(String(seq));
  await expect(row).toContainText(`username=${username}`);
  const cells = row.getByRole("cell");
  await expect(cells.nth(1)).toHaveText(/^e2e-admin-\d+ from \S+$/);
  await expect(cells.nth(2)).toHaveText("user.created");
  await expect(cells.nth(3)).toHaveText(username);
  await expect(cells.nth(0).locator("time")).toHaveAttribute("datetime", /^\d{4}-\d\d-\d\dT/);
  expect(errors).toEqual([]);
});

test("older entries page by entry number; Back and the newest link return", async ({ page }) => {
  // At least two pages of entries (50 per page), whatever else has run.
  const sub = await createUser(page.request, uniqueName("aud-page"));
  for (let i = 0; i < 51; i++) {
    const res = await page.request.put(`/api/admin/users/${sub}/description`, { data: { description: `d${i}` } });
    expect(res.status()).toBe(204);
  }

  await page.goto("/admin/audit");
  await expect(page.getByRole("row")).toHaveCount(51); // header + 50
  const lastOnFirst = Number(await page.getByRole("row").last().getByRole("rowheader").textContent());
  await expect(page.getByRole("link", { name: "Newest entries" })).toBeHidden();

  await page.getByRole("link", { name: "Older entries" }).click();
  await expect(page).toHaveURL(`/admin/audit?before=${lastOnFirst}`);
  await expect.poll(() => firstSeq(page)).toBe(lastOnFirst - 1);
  await expect(page.getByRole("heading", { name: "Entries" })).toBeFocused();

  await page.reload();
  await expect.poll(() => firstSeq(page)).toBe(lastOnFirst - 1);

  await page.goBack();
  await expect(page).toHaveURL("/admin/audit");
  await expect(page.getByRole("link", { name: "Older entries" })).toBeVisible();
  await expect.poll(() => firstSeq(page)).toBeGreaterThan(lastOnFirst);

  await page.goto(`/admin/audit?before=${lastOnFirst}`);
  await page.getByRole("link", { name: "Newest entries" }).click();
  await expect(page).toHaveURL("/admin/audit");
  await expect.poll(() => firstSeq(page)).toBeGreaterThan(lastOnFirst);
});

test("an invalid page shows the server's message", async ({ page }) => {
  await page.goto("/admin/audit?before=0");
  await expect(page.getByRole("alert").last()).toHaveText("before must be a positive entry number.");
});
