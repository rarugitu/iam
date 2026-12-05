// Choosing the page language (LANG §5.1) and naming new passkeys in it
// (LANG §5.9). Each row of the §5.1 table runs in a new browser: a locale
// sets the browser's one preferred language, and an init script stands in
// for a list of several (or none) before the page's own script reads it.
import { addPasskey, expect, freshContext, newUser, signIn, test } from "./fixtures";
import { words, type Lang } from "./words";

type Row = { prefs: string; locale?: string; list?: string[] | "missing"; want: Lang };

const rows: Row[] = [
  { prefs: "pl-PL", locale: "pl-PL", want: "pl" },
  { prefs: "pl", locale: "pl", want: "pl" },
  { prefs: "en-GB", locale: "en-GB", want: "en" },
  { prefs: "en-US", locale: "en-US", want: "en" },
  { prefs: "de-DE", locale: "de-DE", want: "en" },
  { prefs: "de-DE, pl-PL", list: ["de-DE", "pl-PL"], want: "pl" },
  { prefs: "en-US, pl-PL", list: ["en-US", "pl-PL"], want: "en" },
  // Empty: the list is there but names nothing, so navigator.language
  // (pl-PL here) doesn't count.
  { prefs: "empty", locale: "pl-PL", list: [], want: "en" },
  // The rules around the table: the primary subtag is compared without
  // case, and only a missing list falls back to navigator.language.
  { prefs: "PL-pl", list: ["PL-pl"], want: "pl" },
  { prefs: "no list, navigator.language pl-PL", locale: "pl-PL", list: "missing", want: "pl" },
];

for (const row of rows) {
  test(`browser preferences ${row.prefs}: the page is in ${row.want === "pl" ? "Polish" : "English"}`, async ({
    browser,
  }) => {
    const context = await freshContext(browser, { locale: row.locale ?? "en-US" });
    try {
      if (row.list !== undefined) {
        await context.addInitScript((list) => {
          Object.defineProperty(navigator, "languages", { get: () => list ?? undefined, configurable: true });
        }, row.list === "missing" ? null : row.list);
      }
      const page = await context.newPage();
      await page.goto("/login");
      const heading = words[row.want].signIn;
      await expect(page.getByRole("heading", { level: 1 })).toHaveText(heading);
      await expect(page.locator("html")).toHaveAttribute("lang", row.want);
      await expect(page).toHaveTitle(`${heading} · iam`);
    } finally {
      await context.close();
    }
  });
}

// The UI names a new passkey in its page language and the server stores the
// name as sent, so the name doesn't change with the language of whoever
// looks at it later.
test("new passkeys are named in the page language; an English admin sees the Polish name", async ({
  page,
  admin,
  browser,
}) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const en = await newUser(page, browser, { locale: "en-US" });
  const pl = await newUser(page, browser, { locale: "pl-PL" });
  try {
    for (const [user, w] of [
      [en, words.en],
      [pl, words.pl],
    ] as const) {
      await user.page.goto("/passkeys");
      const names = user.page.locator("ul.passkeys .passkey-name");
      await expect(names, "named at enrollment").toHaveText([w.newPasskeyName]);
      await addPasskey(user.page);
      await expect(names, "named when added").toHaveText([w.newPasskeyName, w.newPasskeyName]);
    }

    await page.goto(`/admin/users/${pl.sub}`);
    await expect(page.getByRole("heading", { name: "Passkeys" })).toBeVisible();
    await expect(page.locator("ul.passkeys .passkey-name")).toHaveText(["Klucz dostępu", "Klucz dostępu"]);
  } finally {
    await en.context.close();
    await pl.context.close();
  }
});
