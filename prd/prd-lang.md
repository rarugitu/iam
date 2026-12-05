# PRD: iam interface languages (English and Polish)

| | |
|---|---|
| **Status** | Agreed (Draft v2, approved by the owner 2026-12-05; translation review changed by the owner the same day, LANG §10) |
| **Date** | 2026-12-05 |
| **Builds on** | `prd/prd-iam.md` v3.3 (`v0.1.0`) and `prd/prd-navigation.md` Draft v2 (`v0.2.0`). Everything there still applies, except the one non-goal this document lifts (LANG §3). |
| **Ships as** | `v0.3.0` |
| **Branch** | `lang`: one PR into `main` holding this PRD, the plan and the build |
| **Cite as** | `LANG §n` for this document, `PRD §n` for `prd-iam.md`, `NAV §n` for `prd-navigation.md` |

---

## 1. Summary

iam's web UI gets a second language. English stays the default. When the browser's preferred languages include a supported one, every iam page uses it. Polish is the first language besides English, and in `v0.3.0` the only one.

Translation is built in-house: one small module over browser built-ins (`navigator.languages`, `Intl.DateTimeFormat`), and messages kept next to the code that shows them. There is no new dependency. The API stops sending English sentences and sends stable codes instead, so all UI text lives in one place, the UI. A new passkey is named in the page's language. OIDC, authentication, sessions, tokens, the CLI and the logs don't change.

## 2. Problem

PRD §3 makes localization a non-goal, so every page is in English only. Today:

1. About 220 strings in some 20 UI files are hard-coded in English: page text, button busy states, `aria-label`s, the stacked-table `data-label`s (NAV §5.6) and document titles.
2. The API sends English sentences, `{"error": "This needs the admin role on iam."}`, and the UI shows them as they are: 28 messages in `internal/api`. The audit verification result does the same with its `reason` (`"hash does not match the entry"`). The UI can't translate a sentence the server wrote.
3. Dates use a fixed `"en"` format (`Intl.DateTimeFormat("en", …)`) on My passkeys, the admin pages and the audit log.
4. `index.html` declares `lang="en"`. A Polish page would be read aloud with English pronunciation (WCAG 3.1.1).
5. The server names every new passkey "Passkey" (`authn.DefaultPasskeyName`), so a Polish user's list would start with an English word.

## 3. Scope

### In scope
- Picking the language from the browser's preferences (LANG §5.1).
- Every UI string in English and Polish (LANG §5.2), with completeness checked by the compiler (LANG §5.3).
- Codes instead of English sentences in API errors and the audit verification result (LANG §5.4).
- Dates and times in the page's language (LANG §5.5).
- The page language for assistive technology (LANG §5.6).
- Polish wording rules and terminology (LANG §5.7, Appendix A).
- Layouts that still work with longer Polish text, phones included (LANG §5.8).
- The default name of a new passkey in the page's language (LANG §5.9).

### Lifted non-goal
PRD §3's "localization (the UI is English-only)" is lifted for the web UI, as this document sets out. "Bulk user import", in the same line, stays a non-goal.

### Non-goals
- Languages other than English and Polish, and right-to-left scripts.
- Choosing the language on the server: no `Accept-Language` parsing, no `Vary` header, no language in URLs (`/pl/login`), no per-language `index.html`.
- A language stored per user: no table, column, claim (`locale`) or API field.
- A manual language switch, or a remembered choice: the browser decides, as the system does for the colour scheme (NAV §5.8).
- The OIDC `ui_locales` parameter, which stays ignored (PRD §5.4). The browser's language list is the same signal in practice.
- Translating anything outside the UI: OIDC `error` and `error_description`, discovery, token claims, JSON field names, CLI output, slog logs, `http.Error` text on server paths, and the developer and operator docs.
- Translating audit entries. Their `action`, `target` and `details` are stored and hash-chained (PRD §5.8), so the viewer shows them as recorded. Its own labels and sentences are translated.
- Translating data: usernames, descriptions, passkey names, client IDs, role names and URIs are shown as entered. A stored name never changes with the viewer's language, and existing passkeys keep their names.
- Translation files (JSON, PO, XLIFF), translation tools or services, and loading dictionaries over the network.
- Text the browser or OS draws, such as passkey dialogs and native form validation: it follows the browser's or OS's own language.
- Formatted numbers: iam shows none apart from dates. Entry numbers and counts in sentences stay plain digits.

## 4. Personas

| Persona | Need |
|---|---|
| **User** | A Polish speaker enrolls, signs in to apps and manages passkeys in Polish, without choosing anything. The next prompt, from the OS, is already in Polish. |
| **Admin** | Uses the admin pages in their browser's language. Usernames, client IDs, roles and audit entries look the same in either language. |
| **Developer** | Integrates an app exactly as before: nothing in the protocol changes. iam's sign-in and logout pages follow the user's browser. |

## 5. Requirements

### 5.1 Choosing the language
- Supported languages: `en` (the default) and `pl`.
- At page load, before the first render, the UI reads the browser's ordered list of preferred languages, `navigator.languages` (or `[navigator.language]` if the list is missing). It takes the first entry whose primary subtag, the part before the first `-` compared case-insensitively, is supported. If no entry is, the page is in English.

  | Browser preferences | Page language |
  |---|---|
  | `pl-PL`, or `pl` | Polish |
  | `en-GB`, or `en-US` | English |
  | `de-DE` | English (default) |
  | `de-DE, pl-PL` | Polish |
  | `en-US, pl-PL` | English |
  | empty | English |

- This is the list the browser also sends as `Accept-Language`. Reading it in the browser needs no server change, and `index.html` stays one cacheable file.
- The language covers the whole page: all text, accessible names, the document title, dates and `<html lang>`. A page never mixes languages, apart from data (LANG §3) and text the browser or OS draws.
- Text is in the right language at first paint: no page shows English and then switches.
- The choice holds until the next full page load. A change to the browser's language settings applies from then on, with no live switch.
- Every page follows this rule, including the pages of an app's sign-in and logout flow (`/login?request=…`, the second-passkey prompt, `/sign-out`) and `/error`.

### 5.2 What is translated
Everything the UI shows or announces:
- visible text: headings, paragraphs, labels, buttons and their busy states ("Waiting for your passkey…"), links, notices, empty states, confirmation dialogs and success messages;
- accessible text: `aria-label`s ("Main", "Administration", "Audit log pages"), visually hidden text (the name after "Rename"), and messages in `aria-live` regions;
- the stacked-table labels on phones (`data-label`, NAV §5.6);
- document titles ("Sign in · iam");
- the user status labels (invited, active, disabled), and the fixed reasons of `/error?reason=…`;
- the UI's own errors (iam unreachable, session ended, passkey request cancelled), the text for every API error code and every verification reason code (LANG §5.4).

Not translated: the product name "iam", data (LANG §3), and protocol identifiers shown as such: `client_id`, `redirect_uri`, role names such as `admin`, `audit.pruned` and `audit.rekeyed`.

### 5.3 Messages (in-house)
- **One module, `web/src/i18n.ts`**, holds:
  - the list of supported languages;
  - the choice of LANG §5.1, made once at load, and the result as a constant;
  - a helper that returns a module's messages for that language;
  - the date and time formats (LANG §5.5).

  It should be about 50 lines. It is TypeScript over browser built-ins, with no package.
- **Messages live next to their code.** Each page or component module declares one catalog with an `en` and a `pl` entry. A route's text then ships in that route's chunk, so lazy loading still works (PRD §7, NAV §7) and admin text stays out of the sign-in bundle.
- **Both languages ship in the bundle**, so no dictionary is ever requested. At about 7 KB of English text today, Polish adds an estimated 3–5 KB gzipped across all chunks.
- **The compiler checks completeness.** A `pl` entry must have exactly the keys and types of its `en` entry. A missing, extra or mistyped Polish message fails `tsc -b`, and so `npm run build`. There is no runtime fallback to English, because nothing can be missing.
- **Messages with values are functions**, such as `(name: string) => string`. Messages with markup, such as a bold username or a link inside a sentence, are functions that return JSX. Each language keeps its own word order, and no HTML string is ever injected (LANG §6).
- **No literal UI text in markup.** JSX text and the `aria-label`, `title`, `alt`, `placeholder` and `data-label` attributes take their text from a catalog. A check in `npm run build` fails on a literal (LANG §8).
- **Plural forms:** no message in `v0.2.0` depends on a count's plural form. Entry ranges and the fixed "10 passkeys" read correctly as written in Polish. If a later message needs one, it uses `Intl.PluralRules`, whose Polish categories are `one`, `few`, `many` and `other`. No helper is built before then.

### 5.4 Codes instead of sentences
- **API errors.** Every `/api/*` error response is `{"error": "<code>"}`: a stable snake_case code in place of the English sentence. Statuses don't change. Each code replaces exactly one message:

  | Code | Replaces (`internal/api`) |
  |---|---|
  | `sign_in` | `msgSignIn` |
  | `not_admin` | `msgNotAdmin` |
  | `not_found` | `msgNotFound` |
  | `invalid_username` | `msgInvalidUsername` |
  | `username_taken` | `msgUsernameTaken` |
  | `wrong_status` | `msgWrongStatus` |
  | `last_admin` | `msgLastAdmin` |
  | `link_disabled` | `msgLinkDisabled` |
  | `only_passkey` | `msgOnlyPasskey` |
  | `exists` | `msgExists` |
  | `built_in` | `msgBuiltIn` |
  | `invalid_client_id` | `msgInvalidClientID` |
  | `invalid_role_name` | `msgInvalidRoleName` |
  | `invalid_uri` | `msgInvalidURI` |
  | `invalid_before` | `msgInvalidBefore` |
  | `login_rejected` | `msgLoginRejected` |
  | `not_active` | `msgNotActive` |
  | `invalid_link` | `msgInvalidLink` |
  | `start_again` | `msgStartAgain` |
  | `registration_rejected` | `msgRejected` |
  | `passkey_exists` | `msgPasskeyExists` |
  | `too_many_passkeys` | `msgTooManyPasskeys` |
  | `last_passkey` | `msgLastPasskey` |
  | `invalid_passkey_name` | `msgPasskeyName` |
  | `internal` | the 500 message in `api.go` |
  | `unsupported_media_type`, `body_too_large`, `invalid_body` | the three body errors in `json.go` |

- Each English sentence moves unchanged into the UI's English catalog, so English users see the same text as in `v0.2.0`. The UI maps each code to text in the page's language. An unknown code shows "Something went wrong. Please try again." in that language. The UI never causes the three body errors, so they share that generic text.
- On a 401 the UI keeps its own "session ended" handling (`api.ts`), so `sign_in` only needs text for completeness.
- **Audit verification.** `GET /api/admin/audit/verification` returns `reason` as one of six codes: `missing`, `prev_hash_mismatch`, `hash_mismatch`, `malformed_anchor`, `replaced` and `pruned_present`. The UI translates them. CLI output and slog lines keep today's English text.
- The API is private to the UI (PRD §5.7), so the change needs no versioning. Go tests check codes, not sentences.

### 5.5 Dates and times
- Every date and time uses `Intl.DateTimeFormat` with the page's language, in the browser's time zone, keeping today's styles: medium date and short time on My passkeys and the admin pages, and medium date and long time on the audit log. For 5 December 2026, 14:30 in Warsaw, Polish shows "5 gru 2026, 14:30" and English "Dec 5, 2026, 2:30 PM".
- This covers the session line on My passkeys (NAV §5.9), passkey and link dates, and audit times. `<time datetime>` stays machine-readable.

### 5.6 Accessibility
WCAG 2.2 AA, as PRD §7 requires, in both languages.
- `<html lang>` is set to `en` or `pl` before the first render (WCAG 3.1.1). `index.html` keeps `lang="en"` for the moment before the script runs.
- Data inside Polish text (usernames, client IDs, URIs) doesn't get its own `lang`. These are names and identifiers, which WCAG 3.1.2 exempts.
- NAV §5.7 holds in both languages: focus moves to the `<h1>` after in-app navigation, and the document title changes with it. The two navigations keep different labels.
- Errors announced through `aria-live` are in the page's language.

### 5.7 Polish wording
Claude writes the Polish and reviews every message against these rules and Appendix A. The owner doesn't approve messages one by one: a wording choice Claude can't settle goes to the owner as a question with options (LANG §8, §10).
- **Gender-neutral.** iam knows nothing about a user's gender (PRD §5.1), and Polish marks gender in the past tense and in adjectives ("zalogowałeś"/"zalogowałaś", "zalogowany"/"zalogowana"). Text about the user never uses a gendered form. Use the present tense, the impersonal forms in -no/-to ("Zalogowano", "Wylogowano z iam"), or a noun ("Sesja trwa do…"). User statuses agree with *konto* (neuter): "zaproszone", "aktywne", "wyłączone".
- **Address:** informal second person, imperative on buttons ("Zaloguj się", "Dodaj klucz dostępu"). Pronouns of address are capitalized ("Ty", "Twój"), the polite convention in Polish UI text.
- **Values that can't decline.** A username, client ID, passkey name or role can't take a case ending. Each follows a noun that carries the case ("konto użytkownika {username}", "rola {role} klienta {client}"), or stands in quotation marks („{name}”).
- **Typography:** Polish quotation marks „…”, the ellipsis character "…", and an en dash in ranges ("1–64"). One-letter words (a, i, o, u, w, z) are followed by a non-breaking space so they never end a line.
- **Terminology:** Appendix A. In particular, *passkey* is "klucz dostępu", the Polish term in the passkey dialogs of Apple, Google and Microsoft systems, so iam's page matches the OS prompt that follows it.
- **Security texts keep their exact meaning** (LANG §6).

### 5.8 Longer text
- Polish text often runs 20–30 % longer than English. Every NAV §5.6 rule holds in Polish: no sideways scrolling from 320 px, tap targets of at least 24×24 px (44 px tall in the bar), the bar wrapping to two rows, stacked tables, and dialogs that fit the viewport.
- Nothing is sized to English text: no fixed widths on buttons, links or the bar. Long words wrap as NAV §5.6 already allows in the cards.

### 5.9 New passkey names
- A new passkey is named in the language of the page that adds it: "Passkey" in English, "Klucz dostępu" in Polish. This covers enrollment and re-enrollment (`/enroll`), My passkeys, and the second-passkey prompt.
- The UI sends the name in a new `name` field of `POST /api/enroll/finish` and `POST /api/passkeys/finish`. The field is required: the UI is the API's only client (PRD §5.7).
- The server checks it with the rename rules: 1–64 characters, with no control or invisible characters. A missing or invalid name gets `invalid_passkey_name` and changes nothing: no passkey is stored, and an enrollment or re-enroll link stays usable.
- `authn.DefaultPasskeyName` goes, so the server holds no name text. Audit entries record the passkey's number, not its name (PRD §5.8), so they don't change.
- The name is data from then on. The user can rename it, and admins see it as stored, in either language.

### 5.10 Docs and conventions
- `docs/integration.md`: iam's sign-in, logout and error pages follow the user's browser language (English or Polish), and `ui_locales` is still ignored.
- `CLAUDE.md` and the `iam-conventions` skill name this PRD as a source of truth. "English only" becomes the rules of LANG §5.3 and §5.7, and "localization" leaves the YAGNI non-goal list.

## 6. Security

- No new endpoint, parameter, cookie, storage or header. Only the browser's settings pick the language. No URL or request value does, so a link can't choose a page's language or put text on it.
- Every message is a static string or JSX function in the bundle, which React renders as text. There is no `dangerouslySetInnerHTML`. The CSP is unchanged: no inline script or style, and no fetched dictionaries.
- `/error` keeps its fixed set of reasons (PRD §5.7): the query picks a catalog entry, never the text.
- The codes reveal nothing new. Each replaces exactly one sentence, under the same status.
- The new `name` field (LANG §5.9) gives the user nothing they can't already do by renaming, and it gets the same checks. Its negative tests: missing, empty, 65 characters, a control character and an invisible character. Each is refused with `invalid_passkey_name` and leaves the database, the audit log and the link as they were.
- **Security texts keep their meaning in Polish.** Claude checks each of these against the English before merge:
  - the loopback notice on the sign-in page, "Continue only if you just started that program" (PRD §5.4);
  - the logout confirmation (PRD §5.3);
  - the re-enroll warning that all passkeys and sessions are removed (PRD §5.2);
  - the second-passkey prompt (PRD §5.2);
  - the admin confirmations: disable, delete, end sessions, remove a passkey, revoke a role;
  - the signed-out note that apps notice within 10 minutes;
  - the audit verification results and what verification can't detect (PRD §5.8).
- Run `/security-review` before merge. The change touches `internal/api` error paths, `internal/audit` verification, and enrollment in `internal/authn`.

## 7. Constraints

- **Dependencies:** no new npm or Go dependency (PRD §7). The allowlists don't change. The owner prefers in-house, and these libraries were considered:

  | Option | Runtime packages | Fit for iam |
  |---|---|---|
  | **In-house `i18n.ts`** (chosen) | 0 | About 50 lines over `navigator.languages` and `Intl`. The compiler checks completeness. Catalogs follow route chunks. |
  | `i18next` + `react-i18next` | 3 (with `html-parse-stringify`) | General-purpose: backends, namespaces, detector plugins and its own interpolation syntax, far more than two bundled languages need. Typing the keys takes extra setup. |
  | `react-intl` (FormatJS) | 6 (`@formatjs/*` and `intl-messageformat`) | ICU message syntax, parsed at runtime or by an added precompile step. Strong on plurals, which iam doesn't use. |
  | Lingui (`@lingui/core`, `@lingui/react`) | 36, most through its Babel macro plugin | Needs a macro compile step and an extraction CLI in the Vite build. |
  | `typesafe-i18n` | 1 | Type-safe and dependency-free, but built around a generator that writes files during development. |
  | `rosetta` | 3 (with `dlv` and `templite`) | Tiny, but last published in June 2020, with no React binding and no typed keys. |

  Package counts are the full runtime trees npm resolved on 2026-12-05, React excluded. A library is worth another look only if iam needs languages loaded at runtime, translator tools (PO, XLIFF) or heavy ICU messages. All three are non-goals.
- **Size:** the sign-in route stays under 200 KB gzipped (88.4 KB in `v0.2.0`). `i18n.ts` and both languages' sign-in text add at most 10 KB gzipped to it.
- **Go:** no language code at all. `internal/api` and `internal/audit` replace sentences with codes, and the finish handlers take the `name` field (LANG §5.9).
- **YAGNI (PRD §3):** no new table, column, setting, env var, endpoint, claim or scope. The only new request field is `name` (LANG §5.9). Two languages and no plug-in mechanism. A third language later means one more entry in the language list and in every catalog, and the compiler finds every catalog that lacks one.

## 8. Testing and acceptance

- **Build:**
  - `tsc -b` fails when a Polish message is missing, extra or of the wrong type. A type test, an incomplete catalog marked `@ts-expect-error`, proves this on every build.
  - The literal-text check (LANG §5.3) runs in `npm run build`. It fails on letters in JSX text and on literal `aria-label`, `title`, `alt`, `placeholder` or `data-label` values. In Polish messages it also fails on a one-letter word followed by a plain space instead of a no-break space (LANG §5.7). A small Node script, with no package.
- **Go:**
  - Every API error test checks the code instead of the sentence, and table tests cover each code in LANG §5.4. The same goes for the six verification reasons.
  - A test fails if the API or the verification can return a code the UI has no text for. It reads the UI's list of codes.
  - The `name` field on both finish endpoints: a valid name is stored as sent, and the LANG §6 negative cases are refused with nothing changed. A refused enrollment leaves the link usable.
- **E2E**, on the chromium, firefox and webkit projects:
  - The existing projects and the conformance driver pin `locale: "en-US"`. They stay in English on any machine, and their English text selectors keep working.
  - Choosing the language: each row of the LANG §5.1 table, checking `<html lang>`, the `/login` heading and the document title. Rows with several languages set `navigator.languages` with an init script.
  - A Polish walk through every page and state the suite reaches: enrollment (each state), sign-in, the second-passkey prompt, an app's sign-in with the loopback notice, My passkeys (add, rename, remove, the session line), the top bar, Sign out, `/signed-out`, `/sign-out`, `/error` with each reason, 404, and the admin pages (users, a user with the link panel and the confirmation dialogs, clients, a client, the audit log). Each page has a Polish heading and title, `lang="pl"`, and dates in Polish format.
  - API errors in Polish: at least a taken username, the last passkey, and the last admin.
  - The audit verification sentence in Polish, for an intact chain and for a broken one.
  - Passkey names: a Polish enrollment and a Polish "add passkey" each list "Klucz dostępu". The English ones list "Passkey". An admin with an English browser sees "Klucz dostępu" for the Polish user's passkey.
- **Narrow:** the narrow project runs every NAV §8 check in Polish as well, at 320 and 390 px.
- **Gates:** every `iam-release` gate passes. The sign-in bundle grows by at most 10 KB gzipped over `v0.2.0`. `test/conformance/run.sh` exits 0, with its driver in English. Run `/security-review` before merge.
- **Translation review:** Claude reviews every Polish message against LANG §5.7 and Appendix A before merge, and the security texts of LANG §6 against their English meaning. The owner is asked only about a wording choice Claude can't settle, as a question with options. There is no per-message approval and no EN/PL table in the PR (LANG §10).

## 9. Delivery

- Branch `lang` from `main` at `01172d5` (`v0.2.0`), with one PR into `main`. It merges by squash once approved, and its branch is deleted. Tag `v0.3.0` after the merge.
- The tasks are in `PLAN.md`, milestone L. The owner approved this PRD on 2026-12-05 (`L.00`).

## 10. Decisions

### Design choices
- **In-house, no library:** the owner's preference, and the smallest option that fits (LANG §7).
- **Detection only in the browser:** `index.html` stays one static, cacheable file. No `Vary`, and no language code in Go.
- **Codes, not sentences translated by the server:** all text lives in the UI, and the server never needs the user's language. The API has no other consumer (PRD §5.7).
- **Both languages bundled:** no request and no flash of English. At this size a bundled language costs less than one round trip.
- **Catalogs per module:** code splitting keeps working, and admin text stays out of the sign-in bundle.
- **Compiler-checked completeness:** a missing translation breaks the build, not the page.

### Owner answers to Draft v1 (2026-12-05)
- **Manual language switch:** none. The browser's languages decide, like the colour scheme (was open item 1).
- **`ui_locales`:** still ignored (was open item 2).
- **Default passkey name:** in the page's language, "Klucz dostępu" in Polish. The UI sends it with the finish request (LANG §5.9; was open item 3).
- **Terminology:** Appendix A as drafted, including "klucz dostępu", "dziennik audytu", "klient" for an OIDC client, and capitalized "Ty"/"Twój" (was open item 4).

### Owner decisions during the build (2026-12-05)
- **Translation review:** the owner doesn't approve the Polish message by message. Claude writes and reviews it (LANG §5.7, Appendix A) and asks the owner, with options, only where it can't settle a wording choice (LANG §8).

## 11. Open items

None. The four items in Draft v1 are answered in LANG §10.

## Appendix A. Polish terminology

Approved by the owner on 2026-12-05.

| English | Polish | Note |
|---|---|---|
| passkey / passkeys | klucz dostępu / klucze dostępu | the term in Apple, Google and Microsoft passkey dialogs |
| My passkeys | Moje klucze dostępu | |
| security key | klucz bezpieczeństwa | |
| sign in / sign-in | zaloguj się / logowanie | |
| sign out / Signed out | wyloguj się / Wylogowano | impersonal, gender-neutral |
| Sign in again | Zaloguj się ponownie | |
| session | sesja | "Sesja trwa do {date}." |
| register a passkey, enrollment | zarejestruj klucz dostępu, rejestracja | |
| enrollment link / re-enroll link | link rejestracyjny / link do ponownej rejestracji | |
| user / account | użytkownik / konto | |
| invited / active / disabled | zaproszone / aktywne / wyłączone | agree with *konto* |
| disable / re-enable / delete | wyłącz / włącz ponownie / usuń | |
| end sessions | zakończ sesje | |
| Admin (bar link) | Administracja | the role name `admin` stays as is |
| administrator | administrator | "Poproś administratora…" |
| client | klient | the OIDC term on admin pages; "aplikacja" in text for users |
| role / grant / revoke | rola / przypisz / odbierz | |
| redirect URI / post-logout redirect URI | adres przekierowania / adres przekierowania po wylogowaniu | `redirect_uri` stays as is where shown as a parameter |
| audit log / entry | dziennik audytu / wpis | |
| chain verification | weryfikacja łańcucha | |
| master key | klucz główny | |
| Home | Strona główna | |
| Passkey (default name of a new passkey) | Klucz dostępu | LANG §5.9 |
| Rename / Remove | Zmień nazwę / Usuń | |
| Something went wrong. Please try again. | Coś poszło nie tak. Spróbuj ponownie. | |
