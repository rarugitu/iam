# PRD: iam navigation and phone layouts

| | |
|---|---|
| **Status** | Draft v1, for owner review |
| **Date** | 2026-12-04 |
| **Builds on** | `prd/prd-iam.md` v3.3, released as `v0.1.0`. Everything there still applies; this document only adds to it. |
| **Ships as** | `v0.2.0` |
| **Branch** | `navi`: one PR into `main` holding this PRD, the plan and the build |
| **Cite as** | `NAV §n` for this document, `PRD §n` for `prd-iam.md` |

---

## 1. Summary

iam's web UI gets the navigation it lacks: a top bar on signed-in pages, a home page, a way to sign out of iam itself, a way home from every other page, and layouts that work on phones from 320 px wide. OIDC, authentication, sessions and tokens don't change. The server gains one read-only endpoint, `GET /api/me`.

## 2. Problem

In v0.1.0 each page is a single centred card, and the pages barely link to each other:

| Page | Reached from | Ways out today |
|---|---|---|
| `/` | Typing the address | Always redirects to `/login`, even with a live session |
| `/login` (direct) | `/`, any expired session | Asks for a passkey even when signed in. Afterwards a one-off "Signed in" page links to My passkeys and to "Administration *(admins only)*", which every user sees. |
| `/passkeys` | Only that "Signed in" page and enrollment | None: no home, no admin link, no sign-out |
| `/admin/users`, `/admin/clients`, `/admin/audit` | The "Administration" link | The admin tab row between the three. No My passkeys, no sign-out. |
| `/admin/users/:sub`, `/admin/clients/:id` | A list row | "All users" / "All clients" |
| `/enroll` (any state), `/signed-out`, `/error`, 404 | Links, logout, apps | None: dead ends |

Gaps:
1. Only an app can sign a user out of iam. A user at iam itself can't.
2. There is no home. A signed-in user who opens iam is asked to sign in again.
3. The UI doesn't know who is signed in or whether they are an admin.
4. My passkeys and the admin pages don't link to each other.
5. Enrollment, signed-out, error and 404 pages are dead ends.
6. Nothing is designed for phones. The only CSS media query is the dark-mode one. At phone widths the audit log's 6 columns are squeezed until text breaks mid-word, and no test runs at a phone width.

## 3. Scope

### In scope
- Home routing for `/` and for `/login` opened directly (NAV §5.1).
- A top bar on signed-in pages (NAV §5.2), backed by `GET /api/me` (NAV §5.3).
- Signing out of iam from the top bar (NAV §5.4).
- A home link on every page without the bar, except the pages of an app's sign-in or logout flow (NAV §5.5).
- Phone layouts for the bar and every existing page and component (NAV §5.6).
- Focus and landmark rules for the new navigation (NAV §5.7).

### Non-goals
- Returning to the page you were on after signing in again (`/login?next=…`).
- The admin tab row on user and client detail pages, and breadcrumbs. Detail pages keep "All users" / "All clients".
- A menu button (hamburger), a bottom tab bar, or an account or dashboard page.
- Any iam link on the pages of an app's sign-in or logout flow: `/login?request=…`, the second-passkey prompt, `/sign-out`.
- "Back to the app" links.
- Test projects that emulate phone devices or user agents (NAV §8 checks widths only).
- A session list, profile editing, theming changes. Everything in PRD §3's non-goals stays out.

## 4. Personas

| Persona | Need |
|---|---|
| **User** | Opens iam, often on the phone that holds a passkey, to add, rename or remove passkeys, then signs out. |
| **Admin** | Moves between My passkeys and the admin pages. Sometimes does a quick task on a phone, such as disabling a user or showing a re-enroll QR code. |

## 5. Requirements

### 5.1 Home
- Home is `/passkeys` for a signed-in user and `/login` for everyone else.
- `/` goes home. This is a replace navigation, so Back doesn't return to `/`.
- `/login` without a `request` parameter goes to `/passkeys` when a live session exists, without asking for a passkey.
- A successful sign-in on `/login` without `request` lands on `/passkeys`. The "Signed in" page is removed.
- `/login?request=…`, an app's sign-in, is unchanged. It never skips the passkey prompt because of a session, which keeps PRD §5.4's rule that loopback requests always need a ceremony.
- `/admin` still goes to `/admin/users`.

### 5.2 Top bar
- **Where:** on `/passkeys` and every `/admin/*` page, and on no other page.
- **Contents, in order:**
  - "iam", a link to home;
  - "My passkeys";
  - "Admin", only when `GET /api/me` reports `admin: true`. It links to `/admin`.
  - the signed-in username;
  - a "Sign out" button (NAV §5.4).
- **Markup:**
  - A `<header>` holding `<nav aria-label="Main">`, followed by the page's `<main>`.
  - The existing admin tab row (`nav "Administration"`) stays as it is on the three admin list pages.
  - "My passkeys" has `aria-current="page"` on `/passkeys`. "Admin" has it on every `/admin/*` page.
- **Desktop layout:** a full-width bar above the content card. The card keeps its v0.1.0 widths: 26rem normally, 48rem wide on admin pages.
- **Phone layout:** if the bar doesn't fit on one row, it wraps to two, with no JavaScript and no hidden menu:
  - row 1 holds "iam" and "Sign out";
  - row 2 holds the page links.
  - Below 25rem (400 px) the username is visually hidden but stays in the accessibility tree.
- **Data:** the bar fetches `GET /api/me` when it first appears and keeps the answer while the user moves between bar pages within the app. A full page load fetches it again. Until the answer arrives, the bar keeps its height and shows neither the username nor "Admin". A 401 follows the existing rule in `api.ts`: go to `/login`.
- **Security:** hiding "Admin" is cosmetic. The server still checks the admin role on every admin request (PRD §5.6).

### 5.3 `GET /api/me`
- It answers only for a live session. It is registered like the My passkeys handlers, through the signed-in check.
- `200` returns `{"username": "<username>", "admin": <bool>}`. `admin` means the role `admin` on client `iam`, using the same check as the admin API. There are no other fields.
- Without a live session it returns `401`. That covers no cookie, an unknown, expired or ended session, and a disabled user.
- It is a read, so it is not audited. Like every request that presents the session, it counts as activity (PRD §5.3). It sends `Cache-Control: no-store`, like all of `/api/*`.
- It is the UI's endpoint over the session cookie (PRD §5.7). It has no other consumer and no OpenAPI document.

### 5.4 Sign out
- "Sign out" in the bar ends the iam session at once, with no confirmation. It sends the existing `POST /api/logout` with no client (`{}`), which answers `/signed-out`, and the browser goes there.
- The audit entry is the same as for any logout (PRD §5.8). Apps notice at their next renewal, as `/signed-out` already says (PRD §5.3).
- The request is a same-origin POST, so `http.CrossOriginProtection` guards it (PRD §6). There is no CSRF token.
- While the request runs, the button shows a busy state and keeps focus, like the other buttons (`BusyButton`).

### 5.5 Pages without the bar
- These pages show a visible "Go to iam home" link at the end of the card, styled like a secondary button:
  - enrollment in every state: checking the link, "Register a passkey" / "Replace your passkeys", "Link not usable", "Passkey registered";
  - `/error`, the app-error page, which keeps its "go back to the application" text;
  - 404.
- On `/signed-out` the home link reads **"Sign in again"**, because home for a signed-out user is the sign-in page (§11).
- Each link points to `/`, which picks the destination by NAV §5.1. So "Go to iam home" after an enrollment, when the user is signed in, opens `/passkeys`.
- Unchanged, with no home link:
  - `/login?request=…` and the second-passkey prompt, because a link there drops the app's pending sign-in;
  - `/sign-out`, the logout confirmation, which already says to close the page.
- `/login` opened directly has no home link, because it is home for a signed-out user.

### 5.6 Phones
Every page and every existing component works on a phone.

- **Reflow (WCAG 1.4.10):** from 320 CSS px wide there is no horizontal page scrolling, on every page and in every state the E2E suite reaches.
- **One breakpoint, 40rem (640 px).** Below it:
  - Card and page padding shrink so content keeps its width.
  - The Users, Clients and roles, and Audit log tables show each row as a stacked block, with each cell on its own line under a visual label naming its column.
  - Those labels are hidden from assistive technology so nothing is read twice. The table stays a table: column headers are still announced.
  - If a target browser drops table semantics when the CSS display changes, the tables get explicit ARIA table roles.
- **Tap targets:** every interactive element is at least 24×24 CSS px (WCAG 2.5.8). Below the breakpoint, the bar's links and "Sign out" are at least 44 px tall.
- **Existing components to check one by one:**
  - My passkeys rows: the rename form, and Rename/Remove buttons that wrap under the name.
  - Admin forms: inputs take the full width.
  - The enrollment link panel: the QR code fits the width, and the link wraps but can still be copied.
  - `ConfirmDialog`, the audit paging links, and the loopback notice on the sign-in page.
  - Long client IDs, URIs and usernames wrap instead of overflowing.
- From 40rem up, layouts stay as in v0.1.0 apart from the top bar. Light and dark modes stay automatic, and the bar meets AA contrast in both.

### 5.7 Accessibility
WCAG 2.2 AA, as PRD §7 requires.
- **Focus:** after an in-app navigation (bar links, the admin tab row, list rows, "All users"/"All clients", audit paging), focus moves to the new page's `<h1>` and the document title updates. A full page load starts at the top as usual.
- **Bypass blocks (WCAG 2.4.1):** met by the `header`, `nav` and `main` landmarks. There is no skip link: the bar has five items.
- **Labels:** the two navigations have different labels, "Main" and "Administration".

## 6. Security

- Authentication, sessions, OIDC and tokens don't change. `/api/logout` doesn't change.
- `GET /api/me` returns only the caller's own username and admin flag, over a live session, with `no-store`. It gets negative tests: no cookie, expired session, ended session, disabled user, `admin: false` for a non-admin, and a non-GET method refused.
- Home routing has fixed destinations (`/passkeys`, `/login`). No URL parameter picks where the browser goes, so there is no open redirect. This is one reason "return after re-login" is a non-goal.
- The CSP is unchanged: no inline script or style. The stacked-table labels come from `data-*` attributes through the stylesheet.

## 7. Constraints

- **Dependencies (PRD §7):** still exactly three Go modules and the same npm allowlist. React Router's `NavLink` and nested routes are enough.
- **Size:** the sign-in route stays under 200 KB gzipped (87.19 KB in v0.1.0). The bar loads with the lazily loaded signed-in routes. Only the home routing and the home link are in the sign-in bundle.
- **YAGNI (PRD §3):** no new table, column, setting, env var, claim or scope. The only new endpoint is NAV §5.3.

## 8. Testing and acceptance

- **Go:** table tests for `GET /api/me`, covering NAV §5.3 and §6.
- **E2E**, on the existing chromium, firefox and webkit projects:
  - `/` goes to `/passkeys` when signed in and `/login` when not. A direct `/login` with a session goes to `/passkeys`. A direct sign-in lands on `/passkeys`.
  - Specs that wait for the removed "Signed in" heading are updated (`login`, `enroll`, `ceremony`, `logout`, `fixtures.ts`).
  - The bar appears on `/passkeys` and on each admin page and nowhere else. "Admin" shows only for admins, and the username is shown. `aria-current` is correct, and focus is on the `<h1>` after each bar link.
  - "Sign out" lands on `/signed-out`. Afterwards `/passkeys` goes to `/login`, and the audit log has the logout entry.
  - The home link is on every NAV §5.5 page and lands on the right place signed in and signed out. It is absent from `/login?request=…`, the second-passkey prompt, `/sign-out` and a direct `/login`.
- **Narrow:** one Playwright Chromium project with no device emulation, run at 320 px and 390 px wide. It visits every page in the states above and checks:
  - the document doesn't scroll sideways;
  - every visible interactive element is at least 24×24 px, and the bar items at least 44 px tall;
  - every bar item is inside the viewport;
  - the admin tables use the stacked layout;
  - dialogs fit the viewport.
- **Gates:** every `iam-release` gate still passes, and `test/conformance/run.sh` exits 0. Its login driver uses `/login?request=…`, which doesn't change. Run `/security-review` before merge.

## 9. Delivery

- Branch `navi` from `main` at `4d57408` (v0.1.0 plus a test-only fix), with one PR into `main`. It merges by squash once approved and its branch is deleted. Tag `v0.2.0` after the merge.
- The tasks are in `PLAN.md`, milestone N. The build starts only after the owner approves this PRD: `N.00` stays `[!]` until then (`BLOCKED.md`).

## 10. Decisions agreed (owner Q&A, 2026-12-04)

- **Bar:** a full-width top bar. On phones it wraps to two rows, with no menu button.
- **Home:** My passkeys for every signed-in user.
- **Who's signed in:** a new `GET /api/me` returning `{username, admin}`.
- **Extras:** the Sign out button and links out of dead ends. Return after re-login and admin breadcrumbs are left out.
- **Phones:** everything must work on a smartphone, the navigation and every existing component.
- **Admin tables on phones:** rows stack as labelled blocks.
- **Phone tests:** width checks only, in Chromium at 320 and 390 px.
- **Where the spec lives:** this separate PRD. `prd-iam.md` stays frozen at v3.3 / v0.1.0.
- **Where the bar shows:** signed-in pages only. Every other page gets at least a home link, except the pages of an app's sign-in or logout flow.
- **Sign out:** at once, with no confirmation.
- **Delivery:** one PR from `navi`, released as `v0.2.0`. The PRD is reviewed before the build starts.

## 11. Open items

| Item | Proposal |
|---|---|
| On `/signed-out`, home is the sign-in page | One link, "Sign in again", serves as the home link. There is no second "Go to iam home" pointing to the same place. |
| Admin role changes while the bar is open | The bar keeps its `/api/me` answer until the next full page load. A stale "Admin" link leads to the existing "This needs the admin role on iam." message, and the server still refuses. |
