// A walk through every page and state the suite reaches, in a Polish
// browser (LANG §8): each page has lang="pl", a Polish heading and title,
// and dates in Polish format; API errors, the audit verification sentences
// and new passkey names are Polish too. The texts are the catalogs' Polish
// messages, written out here so a changed translation fails.
import type { Page } from "@playwright/test";
import {
  addPasskey,
  appRedirect,
  authorizeURL,
  callback,
  expect,
  freshContext,
  hold,
  loopbackApp,
  newUser,
  pkce,
  registerApp,
  signIn,
  test,
  uniqueName,
  routed,
} from "./fixtures";
import { polishDate } from "./words";

// This file intercepts requests: no service worker (fixtures.ts, routed).
test.use(routed);

test.use({ locale: "pl-PL" });

// expectPage checks what every page shows: the page language, its one
// heading and the document title.
async function expectPage(page: Page, heading: string) {
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(heading);
  await expect(page.locator("html")).toHaveAttribute("lang", "pl");
  await expect(page).toHaveTitle(`${heading} · iam`);
}

// confirmText answers the next window.confirm with accept and returns its
// message, whitespace normalized as the matchers do.
function confirmText(page: Page, accept: boolean): Promise<string> {
  return new Promise((resolve) =>
    page.once("dialog", async (d) => {
      resolve(d.message().replace(/\s+/g, " "));
      await (accept ? d.accept() : d.dismiss());
    }),
  );
}

test("sign-in, sign-out, error and not-found pages", async ({ page }) => {
  await page.goto("/login");
  await expectPage(page, "Zaloguj się");
  await expect(page.getByText("Użyj klucza dostępu z tego urządzenia, telefonu lub klucza bezpieczeństwa.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Zaloguj się kluczem dostępu" })).toBeVisible();

  await page.goto("/signed-out");
  await expectPage(page, "Wylogowano");
  await expect(page.getByText("Wylogowano Cię z iam.")).toBeVisible();
  await expect(
    page.getByText(
      "Aplikacje, do których logujesz się przez iam, zauważą to w ciągu 10 minut. Na wspólnym urządzeniu wyloguj się też z nich.",
    ),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Zaloguj się ponownie" })).toBeVisible();

  await page.goto("/sign-out");
  await expectPage(page, "Wylogować się z iam?");
  await expect(
    page.getByText(
      "Aplikacja poprosiła iam o wylogowanie Cię. Jeśli to nie Ty prosisz o wylogowanie, zamknij tę stronę.",
    ),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Wyloguj się" })).toBeVisible();

  for (const [reason, text] of [
    ["client", "Aplikacja, która Cię tu przekierowała, nie jest zarejestrowana w iam."],
    ["redirect_uri", "Aplikacja, która Cię tu przekierowała, poprosiła iam o przekierowanie pod adres, którego iam nie zna."],
    ["request", "Nie udało się odczytać żądania logowania od aplikacji."],
    [
      "expired",
      "Żądanie logowania od aplikacji wygasło, zostało już użyte albo rozpoczęto je w innej przeglądarce.",
    ],
  ]) {
    await page.goto(`/error?reason=${reason}`);
    await expectPage(page, "Nie można kontynuować");
    await expect(page.getByText(text!)).toBeVisible();
    await expect(
      page.getByText("Wróć do aplikacji i spróbuj ponownie albo skontaktuj się z jej administratorem."),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Strona główna" })).toBeVisible();
  }

  await page.goto("/no-such-page");
  await expectPage(page, "Nie znaleziono strony");
  await expect(page.getByText("Pod tym adresem nie ma żadnej strony.")).toBeVisible();

  await page.goto("/enroll#not-a-token");
  await expectPage(page, "Nie można użyć linku");
  await expect(page.getByRole("alert")).toHaveText(
    "Ten link jest nieprawidłowy lub wygasł. Poproś administratora o nowy.",
  );
});

test("enrollment, re-enrollment, My passkeys, the top bar and signing out", async ({ page, admin, browser }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const username = uniqueName("pl-user");
  const res = await page.request.post("/api/admin/users", { data: { username } });
  expect(res.status()).toBe(201);
  const { user, link } = (await res.json()) as { user: { sub: string }; link: { url: string } };

  const device = await freshContext(browser);
  try {
    const p = await device.newPage();
    const url = new URL(link.url);

    // Enrollment: checking the link, the form, waiting, registered.
    const begin = await hold(p, "POST", /^\/api\/enroll\/begin$/);
    await p.goto(url.pathname + url.hash);
    await begin.arrived;
    await expect(p.getByText("Sprawdzanie linku…")).toBeVisible();
    await expectPage(p, "Zarejestruj klucz dostępu");
    begin.release();
    await expect(p.getByText(`Konto: ${username}`)).toBeVisible();
    const finish = await hold(p, "POST", /^\/api\/enroll\/finish$/);
    await p.getByRole("button", { name: "Utwórz klucz dostępu" }).click();
    await finish.arrived;
    await expect(p.getByRole("button", { name: "Oczekiwanie na klucz dostępu…" })).toBeVisible();
    finish.release();
    await expectPage(p, "Zarejestrowano klucz dostępu");
    await expect(p.getByText(`Zarejestrowano klucz dostępu dla konta ${username} i zalogowano Cię.`)).toBeVisible();

    // A re-enroll link warns before it replaces anything (PRD §5.2).
    const reenroll = await page.request.post(`/api/admin/users/${user.sub}/link`, { data: {} });
    expect(reenroll.status()).toBe(201);
    const reenrollURL = new URL(((await reenroll.json()) as { link: { url: string } }).link.url);
    const other = await freshContext(browser);
    try {
      const q = await other.newPage();
      await q.goto(reenrollURL.pathname + reenrollURL.hash);
      await expectPage(q, "Zastąp swoje klucze dostępu");
      await expect(
        q.getByText(
          "Zarejestrowanie nowego klucza dostępu usunie wszystkie dotychczasowe klucze dostępu tego konta i zakończy wszystkie jego sesje.",
        ),
      ).toBeVisible();
    } finally {
      await other.close();
    }

    // My passkeys and the top bar.
    await p.goto("/passkeys");
    await expectPage(p, "Moje klucze dostępu");
    const bar = p.locator("header.topbar");
    await expect(bar.getByRole("navigation", { name: "Główna" }).getByRole("link")).toHaveText([
      "Moje klucze dostępu",
    ]);
    await expect(bar.locator(".username")).toHaveText(`Zalogowano jako ${username}`);
    await expect(bar.getByRole("button", { name: "Wyloguj się" })).toBeVisible();
    await expect(p.getByText("Dodaj drugi klucz dostępu.")).toBeVisible();
    await expect(p.getByText("Nie można usunąć jedynego klucza dostępu.")).toBeVisible();
    const names = p.locator("ul.passkeys .passkey-name");
    await expect(names).toHaveText(["Klucz dostępu"]);
    await expect(p.locator("ul.passkeys time")).toHaveText(new RegExp(`^${polishDate.source}$`));
    const sessionLine = p.locator(".session-end");
    await expect(sessionLine).toContainText("Sesja trwa do ");
    await expect(sessionLine).toContainText(". Po 8 godzinach bez aktywności wygaśnie wcześniej.");
    await expect(sessionLine.locator("time")).toHaveText(polishDate);

    // Add, rename (a blank name is refused by the API), remove.
    await addPasskey(p);
    await expect(names).toHaveText(["Klucz dostępu", "Klucz dostępu"]);
    await p.getByRole("button", { name: "Zmień nazwę klucza „Klucz dostępu”" }).nth(1).click();
    await p.getByLabel("Nazwa klucza dostępu").fill(" ");
    await p.getByRole("button", { name: "Zapisz" }).click();
    await expect(p.getByRole("alert")).toHaveText(
      "Nazwa klucza dostępu musi mieć od 1 do 64 znaków i nie może zawierać znaków sterujących ani niewidocznych.",
    );
    await p.getByLabel("Nazwa klucza dostępu").fill("Telefon");
    await p.getByRole("button", { name: "Zapisz" }).click();
    await expect(p.getByRole("status")).toHaveText("Zmieniono nazwę klucza dostępu.");
    await expect(names).toHaveText(["Klucz dostępu", "Telefon"]);

    await p.getByRole("button", { name: "Usuń klucz „Telefon”" }).click();
    const dialog = p.getByRole("dialog", { name: "Usunąć klucz „Telefon”?" });
    await expect(dialog).toContainText("Nie będzie można się nim już zalogować.");
    await expect(dialog).toContainText(
      "Wszystkie inne przeglądarki, w których trwa Twoja sesja, również na urządzeniu z tym kluczem, zostaną wylogowane; aplikacje zauważą to w ciągu 10 minut. Ta przeglądarka pozostanie zalogowana.",
    );
    await dialog.getByRole("button", { name: "Usuń klucz dostępu" }).click();
    await expect(p.getByRole("status")).toHaveText("Usunięto klucz „Telefon”.");
    await expect(names).toHaveText(["Klucz dostępu"]);

    // The last passkey, refused by the API: the page still offers a second
    // one that another tab has just removed.
    await addPasskey(p);
    const { passkeys } = (await (await p.request.get("/api/passkeys")).json()) as { passkeys: { id: number }[] };
    expect(passkeys).toHaveLength(2);
    await p.getByRole("button", { name: "Usuń klucz „Klucz dostępu”" }).first().click();
    expect((await p.request.delete(`/api/passkeys/${passkeys[1]!.id}`)).status()).toBe(204);
    await p.getByRole("dialog").getByRole("button", { name: "Usuń klucz dostępu" }).click();
    await expect(p.getByRole("alert")).toHaveText("To Twój jedyny klucz dostępu. Zanim go usuniesz, dodaj kolejny.");

    // Signing out from the bar.
    await bar.getByRole("button", { name: "Wyloguj się" }).click();
    await expect(p).toHaveURL("/signed-out");
    await expectPage(p, "Wylogowano");
  } finally {
    await device.close();
  }
});

test("an app's sign-in: the loopback notice and the second-passkey prompt", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  const client = await registerApp(page.request, { redirectURIs: [callback, "http://127.0.0.1/cb"] });

  await page.goto(authorizeURL(client, pkce().challenge, { redirect_uri: `${loopbackApp}/cb` }));
  await expectPage(page, "Zaloguj się");
  await expect(
    page.getByText(
      `Aplikacja ${client} prosi o zalogowanie. Wynik logowania trafi do programu działającego na tym urządzeniu pod adresem ${new URL(loopbackApp).host}.`,
    ),
  ).toBeVisible();
  await expect(
    page.getByText("Kontynuuj tylko wtedy, gdy ten program został przed chwilą uruchomiony przez Ciebie."),
  ).toBeVisible();

  await page.goto(authorizeURL(client, pkce().challenge, { prompt: "login" }));
  await expect(page.getByText(`Aplikacja ${client} (${new URL(callback).host}) prosi o zalogowanie.`)).toBeVisible();
  await expect(
    page.getByText("Masz już aktywną sesję iam, ale ta aplikacja wymaga ponownego potwierdzenia kluczem dostępu."),
  ).toBeVisible();
  await page.getByRole("button", { name: "Zaloguj się kluczem dostępu" }).click();
  await expectPage(page, "Dodaj drugi klucz dostępu");
  await expect(
    page.getByText(
      "Masz tylko jeden klucz dostępu, a iam nie używa haseł, więc nie ma innego sposobu logowania. Dodaj klucz dostępu na innym urządzeniu lub kluczu bezpieczeństwa, aby nadal móc się logować, jeśli stracisz ten.",
    ),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Dodaj drugi klucz dostępu" })).toBeVisible();
  const landed = await appRedirect(page, () => page.getByRole("button", { name: "Przejdź do aplikacji" }).click());
  expect(`${landed.origin}${landed.pathname}`).toBe(callback);
});

test("admin: users, a user with its link panel and confirmations", async ({ page, admin, browser }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  // The page's status comes before the link panel's own.
  await page.locator("header.topbar").getByRole("link", { name: "Administracja" }).click();
  await expectPage(page, "Użytkownicy");
  const adminNav = page.getByRole("navigation", { name: "Administracja" });
  await expect(adminNav.getByRole("link")).toHaveText(["Użytkownicy", "Klienci i role", "Dziennik audytu"]);
  await expect(page.getByRole("columnheader")).toHaveText(["Nazwa użytkownika", "Stan", "Opis"]);

  // A new user: the link panel, the list, a taken username.
  const invited = uniqueName("pl-invited");
  await page.getByLabel("Nazwa nowego użytkownika").fill(invited);
  await page.getByRole("button", { name: "Utwórz użytkownika" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Utworzono użytkownika ${invited}.`);
  const panel = page.getByRole("region", { name: `Link rejestracyjny dla użytkownika ${invited}` });
  await expect(panel).toContainText(
    `Każdy, kto ma ten link, może zarejestrować klucz dostępu do konta ${invited}: przekaż go tylko osobie, do której należy to konto.`,
  );
  await expect(panel.locator("time")).toHaveText(polishDate);
  await expect(panel.getByRole("button", { name: "Kopiuj link" })).toBeVisible();
  await expect(panel.getByRole("img", { name: `Kod QR linku rejestracyjnego dla użytkownika ${invited}` })).toBeVisible();
  const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: invited, exact: true }) });
  await expect(row.locator('[data-label="Stan"]')).toHaveText("Zaproszone");
  await page.getByLabel("Nazwa nowego użytkownika").fill(invited);
  await page.getByRole("button", { name: "Utwórz użytkownika" }).click();
  await expect(page.getByRole("alert")).toHaveText("Ta nazwa użytkownika jest zajęta.");

  // An invited user's page: the enrollment link and the delete question.
  await row.getByRole("link", { name: invited, exact: true }).click();
  await expectPage(page, invited);
  await expect(page.locator(".facts dt")).toHaveText(["Stan", "Identyfikator (sub)"]);
  await expect(page.locator(".facts dd").first()).toHaveText("Zaproszone");
  await expect(
    page.getByText("Link rejestracyjny pozwala zarejestrować pierwszy klucz dostępu. Jest ważny 24 godziny."),
  ).toBeVisible();
  await page.getByRole("button", { name: "Wydaj link rejestracyjny" }).click();
  await expect(page.getByRole("status").first()).toHaveText("Wydano link. Wcześniejszy nieużyty link przestał działać.");
  await expect(page.getByRole("heading", { name: `Link rejestracyjny dla użytkownika ${invited}` })).toBeVisible();
  const asked = confirmText(page, false);
  await page.getByRole("button", { name: "Usuń użytkownika" }).click();
  expect(await asked).toBe(
    `Usunąć użytkownika ${invited} razem z kluczami dostępu, sesjami, linkiem i rolami? Tego nie można cofnąć.`,
  );

  // An active user, enrolled in Polish, holding a role.
  const user = await newUser(page, browser, { username: uniqueName("pl-active") });
  await user.context.close();
  const client = await registerApp(page.request, { roles: ["reader"] });
  await page.goto(`/admin/users/${user.sub}`);
  await expectPage(page, user.username);
  await expect(page.locator(".facts dd").first()).toHaveText("Aktywne");
  await expect(page.getByRole("heading", { name: "Klucze dostępu" })).toBeVisible();
  await expect(
    page.getByText(
      `To jedyny klucz dostępu użytkownika ${user.username}, więc nie można go usunąć. Jeśli klucz zaginął, wydaj link do ponownej rejestracji; jeśli mógł zostać skradziony, najpierw wyłącz konto.`,
    ),
  ).toBeVisible();
  const passkeys = page.locator("ul.passkeys:not(.roles)");
  await expect(passkeys.locator(".passkey-name")).toHaveText(["Klucz dostępu"]);
  await expect(passkeys.locator("time")).toHaveText(polishDate);

  await page.getByRole("button", { name: "Wydaj link do ponownej rejestracji" }).click();
  const reenroll = page.getByRole("region", { name: `Link do ponownej rejestracji dla użytkownika ${user.username}` });
  await expect(reenroll).toContainText(
    `Użycie go usunie obecne klucze dostępu konta ${user.username} i zakończy wszystkie sesje tego konta.`,
  );

  await expect(page.getByText("Brak ról.")).toBeVisible();
  const role = `reader w kliencie ${client}`;
  await page.getByLabel("Rola do przypisania").selectOption({ label: role });
  await page.getByRole("button", { name: "Przypisz rolę" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Użytkownik ${user.username} ma teraz rolę ${role}.`);
  await expect(page.locator("ul.roles .passkey-name")).toHaveText([role]);
  await page.getByRole("button", { name: `Odbierz rolę ${role}` }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Użytkownik ${user.username} nie ma już roli ${role}.`);

  await page.getByRole("button", { name: "Zakończ wszystkie sesje" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Zakończono sesje użytkownika ${user.username}.`);

  // Disabled: no link, and its only passkey may go (PRD §5.1).
  await page.getByRole("button", { name: "Wyłącz użytkownika" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Wyłączono użytkownika ${user.username}.`);
  await expect(page.locator(".facts dd").first()).toHaveText("Wyłączone");
  await expect(page.getByText("Dla wyłączonego konta nie można wydać linku. Najpierw włącz je ponownie.")).toBeVisible();
  await page.getByRole("button", { name: "Usuń klucz „Klucz dostępu”" }).click();
  const dialog = page.getByRole("dialog", { name: `Usunąć klucz „Klucz dostępu” użytkownika ${user.username}?` });
  await expect(dialog).toContainText(`Nie będzie można się nim już zalogować na konto ${user.username}.`);
  await expect(dialog).toContainText(
    `To jedyny klucz dostępu tego konta: po ponownym włączeniu konto ${user.username} będzie miało stan „zaproszone” i będzie potrzebny nowy link rejestracyjny.`,
  );
  await dialog.getByRole("button", { name: "Anuluj" }).click();
  await page.getByRole("button", { name: "Włącz użytkownika ponownie" }).click();
  await expect(page.getByRole("status").first()).toHaveText(`Włączono ponownie użytkownika ${user.username}.`);
  await expect(page.locator(".facts dd").first()).toHaveText("Aktywne");
});

test("admin: clients and a client", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  await page.goto("/admin/clients");
  await expectPage(page, "Klienci i role");
  await expect(page.getByRole("columnheader")).toHaveText(["client_id", "Role", "Adresy przekierowania"]);
  await expect(page.getByRole("row").filter({ hasText: "(wbudowany)" })).toHaveCount(1);

  const client = uniqueName("pl-app");
  await page.getByLabel("client_id nowego klienta").fill(client);
  await page.getByRole("button", { name: "Utwórz klienta" }).click();
  await expect(page.getByRole("status")).toHaveText(
    `Utworzono klienta ${client}. Otwórz go, aby dodać adresy przekierowania i role.`,
  );
  await page.getByRole("link", { name: client, exact: true }).click();
  await expectPage(page, client);
  await expect(page.getByRole("heading", { level: 2 })).toHaveText([
    "Adresy przekierowania",
    "Adresy przekierowania po wylogowaniu",
    "Role",
    "Usuwanie",
  ]);
  await expect(page.getByText("Brak.")).toHaveCount(2);

  await page.getByLabel("Nowy adres przekierowania", { exact: true }).fill("http://app.example/cb");
  await page.getByRole("button", { name: "Dodaj adres przekierowania", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "Adres przekierowania musi być bezwzględnym adresem URI https z nazwą hosta pisaną małymi literami albo adresem http na 127.0.0.1, [::1] lub localhost; bez danych użytkownika, fragmentu, symboli wieloznacznych ani spacji.",
  );
  await page.getByLabel("Nowy adres przekierowania", { exact: true }).fill(callback);
  await page.getByRole("button", { name: "Dodaj adres przekierowania", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText(`Dodano adres ${callback}.`);

  await page.getByLabel("Nazwa nowej roli").fill("reader");
  await page.getByRole("button", { name: "Utwórz rolę" }).click();
  await expect(page.getByRole("status")).toHaveText("Utworzono rolę reader.");
  await page.getByLabel("Nazwa nowej roli").fill("reader");
  await page.getByRole("button", { name: "Utwórz rolę" }).click();
  await expect(page.getByRole("alert")).toHaveText("To już istnieje.");
  await page.getByRole("button", { name: "Zmień nazwę roli reader" }).click();
  await page.getByLabel("Nowa nazwa roli reader").fill("viewer");
  await page.getByRole("button", { name: "Zapisz" }).click();
  await expect(page.getByRole("status")).toHaveText("Zmieniono nazwę roli reader na viewer.");
  let asked = confirmText(page, true);
  await page.getByRole("button", { name: "Usuń rolę viewer" }).click();
  expect(await asked).toBe(
    `Usunąć rolę viewer klienta ${client}? Rola zostanie odebrana wszystkim użytkownikom, którzy ją mają; aplikacje zobaczą to w następnym tokenie (w ciągu 10 minut).`,
  );
  await expect(page.getByRole("status")).toHaveText("Usunięto rolę viewer.");

  asked = confirmText(page, false);
  await page.getByRole("button", { name: "Usuń klienta" }).click();
  expect(await asked).toBe(
    `Usunąć klienta ${client} razem z adresami przekierowania, rolami i ich przypisaniami? Jego aplikacja nie będzie mogła już logować użytkowników. Tego nie można cofnąć.`,
  );

  await page.goto("/admin/clients/iam");
  await expectPage(page, "iam");
  await expect(page.getByText(/^Klient wbudowany\./)).toBeVisible();
});

test("admin: the audit log and its verification sentences", async ({ page, admin }) => {
  expect(admin).toBeDefined();
  await signIn(page);
  await page.goto("/admin/audit");
  await expectPage(page, "Dziennik audytu");
  await expect(page.getByRole("status")).toHaveText(/^Zweryfikowano: wpisy od 1 do \d+ są nienaruszone\.$/);
  await expect(page.locator(".facts dt")).toHaveText(["Najnowszy wpis", "Jego hash"]);
  await expect(page.getByText("Weryfikacja nie wykryje:")).toBeVisible();
  await expect(page.locator(".note li")).toHaveCount(3);
  await expect(page.getByRole("columnheader")).toHaveText(["Wpis", "Czas", "Wykonawca", "Akcja", "Cel", "Szczegóły"]);
  const first = page.getByRole("row").nth(1);
  await expect(first.locator("[data-label]")).toHaveCount(6);
  await expect(first.locator('[data-label="Czas"] time')).toHaveText(polishDate);
  await expect(page.getByRole("cell").filter({ hasText: /^e2e-admin-\d+ z\sadresu\s\S+$/ }).first()).toBeVisible();

  // A broken chain can't be made on the shared database (audit.spec.ts),
  // so these verification answers are faked; Go tests make the real ones.
  const hash = "ab".repeat(32);
  for (const [answer, sentence] of [
    [{ first: 1, head: 0, head_hash: "", ok: true }, "Dziennik jest pusty."],
    ...(
      [
        ["missing", "brak wpisu"],
        ["prev_hash_mismatch", "prev_hash nie zgadza się z poprzednim wpisem"],
        ["hash_mismatch", "hash nie zgadza się z wpisem"],
        ["malformed_anchor", "nieprawidłowy wpis audit.pruned lub audit.rekeyed"],
        ["replaced", "wpis już zweryfikowany przez iam został usunięty lub zastąpiony"],
        ["pruned_present", "wpis istnieje, choć wcześniejszy wpis audit.pruned go usunął"],
      ] as const
    ).map(
      ([reason, text]) =>
        [
          { first: 1, head: 9, head_hash: hash, ok: false, broken_seq: 7, reason },
          `Weryfikacja nie powiodła się przy wpisie 7: ${text}. Dziennik został zmieniony poza iam.`,
        ] as const,
    ),
  ] as const) {
    await page.route("**/api/admin/audit/verification", (route) => route.fulfill({ json: answer }));
    await page.reload();
    await expect(page.getByRole("status")).toHaveText(sentence);
    await page.unrouteAll();
  }

  for (const [answer, note] of [
    [
      { first: 13, head: 20, head_hash: hash, ok: true, rekeyed: 12 },
      "Wpisy do 12 włącznie zapisano z użyciem zastąpionego klucza głównego, więc nie można ich zweryfikować. Najnowszy wpis audit.rekeyed wskazuje ostatni z nich i od niego zaczyna się weryfikacja. Tak jak pozostałe wpisy, zostaną usunięte po rocznym okresie przechowywania.",
    ],
    [
      { first: 40, head: 90, head_hash: hash, ok: true },
      "Wpisy wcześniejsze niż 40 usunięto po rocznym okresie przechowywania. Najnowszy wpis audit.pruned wskazuje ostatni usunięty i od niego zaczyna się weryfikacja.",
    ],
  ] as const) {
    await page.route("**/api/admin/audit/verification", (route) => route.fulfill({ json: answer }));
    await page.reload();
    await expect(page.getByRole("status")).toHaveText(
      `Zweryfikowano: wpisy od ${answer.first} do ${answer.head} są nienaruszone.`,
    );
    await expect(page.getByText(note)).toBeVisible();
    await page.unrouteAll();
  }

  await page.route("**/api/admin/audit/verification", (route) =>
    route.fulfill({ status: 500, json: { error: "internal" } }),
  );
  await page.reload();
  await expect(page.getByRole("alert").first()).toHaveText(
    "Nie udało się przeprowadzić weryfikacji: Coś poszło nie tak. Spróbuj ponownie.",
  );
  await page.unrouteAll();

  await page.goto("/admin/audit?before=0");
  await expect(page.getByRole("alert").last()).toHaveText("Parametr before musi być dodatnim numerem wpisu.");
});
