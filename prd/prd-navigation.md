# PRD: iam navigation and phone layouts

| | |
|---|---|
| **Status** | Agreed: Draft v2 (approved by the owner 2026-12-04, shipped) plus NAV §5.10, the installable app (Draft v4, approved by the owner 2026-12-12, NAV §10) |
| **Date** | 2026-12-04; NAV §5.10 added 2026-12-12 |
| **Builds on** | `prd/prd-iam.md` v3.3, released as `v0.1.0`. Everything there still applies; this document only adds to it. NAV §5.10 also builds on `prd/prd-lang.md` (`v0.3.0`). |
| **Ships as** | `v0.2.0`. NAV §5.10 ships as `v0.4.0`. |
| **Branch** | `navi`: one PR into `main` holding this PRD, the plan and the build. NAV §5.10: branch `pwa`, the same way (NAV §9). |
| **Cite as** | `NAV §n` for this document, `PRD §n` for `prd-iam.md` |

---

## 1. Summary

iam's web UI gets the navigation it lacks: a top bar on signed-in pages, a home page, a way to sign out of iam itself, a way home from every other page, the session's end time on My passkeys, and layouts that work on phones from 320 px wide, in light and dark mode. OIDC, authentication, sessions and tokens don't change. The server gains one read-only endpoint, `GET /api/me`.

Drafts v3 and v4 add the installable app (NAV §5.10). iam installs from the browser as a standalone app on phones and desktops, through a web app manifest and icons. A minimal service worker shows an offline page when iam can't be reached, and does nothing else. OIDC, sessions and the pages don't change.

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
6. Users can't see when their iam session ends.
7. Nothing is designed for phones. The only CSS media query is the dark-mode one. At phone widths the audit log's 6 columns are squeezed until text breaks mid-word, and no test runs at a phone width.
8. iam isn't an installable app (added in Draft v3, after `v0.3.4`). There is no web app manifest, so browsers don't offer to install it. Where a browser installs any site anyway (Chrome, Edge and Safari can), iam gets no proper icon or colours, and its name is whatever page was open, such as "Sign in · iam".

## 3. Scope

### In scope
- Home routing for `/` and for `/login` opened directly (NAV §5.1).
- A top bar on signed-in pages (NAV §5.2), backed by `GET /api/me` (NAV §5.3).
- Signing out of iam from the top bar (NAV §5.4).
- A home link on every page without the bar, except the pages of an app's sign-in or logout flow (NAV §5.5).
- Phone layouts for the bar and every existing page and component (NAV §5.6).
- Focus and landmark rules for the new navigation (NAV §5.7).
- Automatic light and dark mode that follows the system theme live, everywhere (NAV §5.8).
- The session's end time on My passkeys (NAV §5.9).
- Installing iam as a standalone app, a PWA, on phones and desktops (NAV §5.10).

### Non-goals
- Returning to the page you were on after signing in again (`/login?next=…`).
- The admin tab row on user and client detail pages, and breadcrumbs. Detail pages keep "All users" / "All clients".
- A menu button (hamburger), a bottom tab bar, or an account or dashboard page.
- Any iam link on the pages of an app's sign-in or logout flow: `/login?request=…`, the second-passkey prompt, `/sign-out`.
- "Back to the app" links.
- Test projects that emulate phone devices or user agents (NAV §8 checks widths only).
- A live countdown of the session, session times on admin pages, and the enrollment link's expiry on `/enroll`. Apps' token lifetimes can't be shown either: those tokens live in the apps, and iam's pages never see them.
- A manual light/dark switch, or a theme that is remembered: the system theme decides.
- A session list, profile editing, and colours or themes beyond the light and dark ones v0.1.0 has. Everything in PRD §3's non-goals stays out.
- For the installable app (NAV §5.10):
  - using any page offline, and any caching or storage in the service worker (Cache Storage, IndexedDB); background sync;
  - an install button, banner or instructions page in iam, and any use of `beforeinstallprompt`;
  - push notifications, badges, app shortcuts, share targets, protocol and file handlers, window controls overlay, and store packages (Play Store TWA, Microsoft Store, App Store);
  - CSS or code that depends on `display-mode`, and iOS splash images.

## 4. Personas

| Persona | Need |
|---|---|
| **User** | Opens iam, often on the phone that holds a passkey, to add, rename or remove passkeys, then signs out. May install iam on the phone's home screen and open it like an app. |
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
- It answers only for a live session, using the same signed-in check as the My passkeys handlers.
- `200` returns `{"username": "<username>", "admin": <bool>, "session_ends_at": <unix seconds>}`. There are no other fields.
  - `admin` means the role `admin` on client `iam`, using the same check as the admin API.
  - `session_ends_at` is this session's absolute end: its creation time plus 7 days (PRD §5.3). It describes only the caller's own session.
- Without a live session it returns `401`. That covers no cookie, an unknown, expired or ended session, and a disabled user.
- It is a read, so it is not audited. Like every request that presents the session, it counts as activity (PRD §5.3). It sends `Cache-Control: no-store`, like all of `/api/*`.
- It is the UI's endpoint over the session cookie (PRD §5.7). It has no other consumer and no OpenAPI document.

### 5.4 Sign out
- "Sign out" in the bar ends the iam session at once, with no confirmation. It sends the existing `POST /api/logout` with no client (`{}`), which answers `/signed-out`, and the browser goes there.
- The audit entry is the same as for any logout (PRD §5.8). Apps notice at their next renewal, as `/signed-out` already says (PRD §5.3).
- The request is a same-origin POST, so `http.CrossOriginProtection` guards it (PRD §6). There is no CSRF token.
- While the request runs, the button shows a busy state and keeps focus, like the other buttons (`BusyButton`).

### 5.5 Pages without the bar
- These pages show a visible **"Home"** link at the end of the card, styled like a secondary button:
  - enrollment in every state: checking the link, "Register a passkey" / "Replace your passkeys", "Link not usable", "Passkey registered";
  - `/error`, the app-error page, which keeps its "go back to the application" text;
  - 404.
- On `/signed-out` the only link is "Sign in again" (to `/login`), new in v0.2.0, which serves as its home link. There is no second "Home" link to the same place.
- Each link points to `/`, which picks the destination by NAV §5.1. So "Home" after an enrollment, when the user is signed in, opens `/passkeys`.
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
- From 40rem up, layouts stay as in v0.1.0 apart from the top bar. Phone layouts follow NAV §5.8 in both colour schemes.

### 5.7 Accessibility
WCAG 2.2 AA, as PRD §7 requires.
- **Focus:** after an in-app navigation (bar links, the admin tab row, list rows, "All users"/"All clients", audit paging), focus moves to the new page's `<h1>` and the document title updates. A full page load starts at the top as usual.
- **Bypass blocks (WCAG 2.4.1):** met by the `header`, `nav` and `main` landmarks. There is no skip link: the bar has five items.
- **Labels:** the two navigations have different labels, "Main" and "Administration".

### 5.8 Colour schemes
PRD §7 already requires light and dark mode via `prefers-color-scheme`, and v0.1.0 has it. This section makes the rules explicit and extends them to the new parts.
- **Automatic:** the system theme picks light or dark. When the system theme changes, an open page switches at once: no reload and no JavaScript, because the theme's CSS rules re-apply live. There is no manual switch.
- **Everywhere:** every page and component in both modes, including the top bar, the Home link, the stacked tables, the session line (NAV §5.9) and the phone layouts. New elements take their colours only from the theme variables in `styles.css`, never fixed values.
- **Native controls:** inputs, buttons, scrollbars and dialogs follow the theme through `color-scheme: light dark`, which v0.1.0 already sets.
- **Contrast:** WCAG 2.2 AA in both modes, for text and for focus indicators.
- **Exception:** the enrollment QR code stays dark on white in both modes so every phone camera can read it. v0.1.0 already does this.

### 5.9 Session end on My passkeys
- Below the passkey list, My passkeys shows one fixed line: "Signed in until <date, time>. 8 hours without activity signs you out sooner."
- The time is `session_ends_at` from `GET /api/me`, in the browser's time zone and the date-time format of the admin pages, inside a `<time datetime>` element.
- It reuses the bar's `/api/me` answer, with no extra request. There is no timer, and it doesn't update while the page is open.
- The 8-hour figure is PRD §5.3's idle timeout. The admin pages don't show the line.

### 5.10 Installable app (PWA)
iam can be installed from the browser as a standalone app: an icon on a phone's home screen, or an app window on a desktop. It is the same web UI from the same server. Installing changes how iam's own pages open, not what they do.

- **Manifest:** `/manifest.webmanifest`, a static file in `web/public`. `index.html` links it with `<link rel="manifest" href="/manifest.webmanifest">`. It has exactly these members:

  | Member | Value | Why |
  |---|---|---|
  | `id` | `"/"` | The app's identity. It never changes, so browsers keep seeing one app even if `start_url` changes later. |
  | `name`, `short_name` | `"iam"` | The product name, which is never translated (LANG §5.2). One static file serves both languages. |
  | `start_url` | `"/"` | Home (NAV §5.1): My passkeys when signed in, sign-in otherwise. No query string, so nothing marks app launches. |
  | `scope` | `"/"` | Every iam page. iam's pages share no narrower path prefix. |
  | `display` | `"standalone"` | Its own window, without the browser's address bar and tabs. |
  | `theme_color` | `#ffffff` | The light `--surface`, the top bar's colour. `index.html` overrides it for both schemes (below). |
  | `background_color` | `#f4f5f7` | The light `--bg`, for the splash screen shown before the first paint. |
  | `icons` | the three below | |

  No other member. `prefer_related_applications` stays absent, which is what installing requires. `lang`, `dir` and `description` are left out, because one static file can't follow the page's language (LANG §5.1). `orientation` is left out, so the app turns with the device like the pages do.
- **Icons**, cut from the same 512 px master as `favicon.ico` and `apple-touch-icon.png`:

  | File | Size | `purpose` | Look |
  |---|---|---|---|
  | `/icon-192.png` | 192×192 | `any` | Transparent, padlock at full height, like the favicon |
  | `/icon-512.png` | 512×512 | `any` | The same |
  | `/icon-maskable-512.png` | 512×512 | `maskable` | Opaque white, padlock at 62 % height, inside the central 80 % safe zone, like `apple-touch-icon.png` |

  `apple-touch-icon.png` (180 px) stays: iPhone and iPad use it for the home-screen icon.
- **Served** by the SPA handler like the other top-level files (PRD §7), with `Cache-Control: no-cache`. The manifest is `Content-Type: application/manifest+json`. Go's MIME table doesn't know `.webmanifest`, so the server names the type itself instead of sniffing. The icons are `image/png`.
- **`index.html`** keeps its viewport, `color-scheme`, favicon and `apple-touch-icon` tags, and gains:
  - the manifest link;
  - `<meta name="theme-color" media="(prefers-color-scheme: light)" content="#ffffff">` and the same with `dark` and `#1f2228`, the `--surface` of each scheme. Browsers prefer these to the manifest's `theme_color`, so the title bar or status bar follows the system theme like the pages (NAV §5.8);
  - `<meta name="apple-mobile-web-app-title" content="iam">`, so iPhone and iPad suggest "iam" as the icon's name, not the open page's title.
- **Colours:** the manifest and the `theme-color` tags can't read CSS variables, so they hold copies of the `styles.css` values. This is the one exception to NAV §5.8's rule on fixed colours. A test keeps the copies equal to the variables (NAV §8). Chrome on Android has one splash colour, the light `--bg`, so a dark-mode launch shows a light splash for a moment before the first paint (NAV §10).
- **No safe-area work:** the viewport keeps the default `viewport-fit`, so the system keeps content clear of notches and the status bar, and iam needs no `env(safe-area-inset-*)` CSS. No `apple-mobile-web-app-capable` or status-bar style either: Safari takes `display` from the manifest.
- **Installing** happens only through the browser's own UI. iam shows no install button, banner or instructions, and uses neither `beforeinstallprompt` nor the newer `<install>` element and `navigator.install()`. Where iam installs as a standalone app:

  | Platform | Browser | How |
  |---|---|---|
  | Windows, macOS, Linux | Chrome, Edge | The install icon in the address bar, or the menu |
  | macOS | Safari 17 and later | File > Add to Dock |
  | Android | Chrome (with Google services) | Install app, as a real app (WebAPK) |
  | iPhone, iPad | Safari, and Chrome, Edge and Firefox from iOS 16.4 | Share > Add to Home Screen |

  Firefox on the desktop doesn't install apps, and Firefox and Edge on Android add only a home-screen shortcut that opens a browser tab. iam stays an ordinary page there, which is acceptable.
- **In the app window:**
  - The pages, languages (LANG §5.1), colour schemes (NAV §5.8) and phone layouts (NAV §5.6) are the same as in a tab. iam has no CSS or code for `display-mode`.
  - No page is a dead end without the browser's controls. The top bar (NAV §5.2) and the home links (NAV §5.5) already give every page a way on, and the UI has no links that leave iam.
  - Passkeys work as in a tab: sign-in, enrollment and adding a passkey. Passkeys are bound to iam's host (PRD §8), not to the window.
  - **Sessions don't change** (PRD §5.3). The session cookie lasts up to the 7-day limit, so opening the app again within the session lands on My passkeys without a passkey prompt. On Android and on desktops the app shares the browser's cookies, so the app and the browser are signed in together. On iPhone and iPad a Home Screen app keeps its own storage: the user signs in once inside the app with their passkey, and signing out in the app or in Safari ends only that one's session, as with any second browser. On macOS, Safari copies its cookies to a Dock app once, when it is added, so the app starts signed in; after that it keeps its own storage too.
  - **Offline:** iam can't work offline. Passkey ceremonies, the session and the API all need the server. When a page can't load, iam shows its offline page (below) instead of the browser's error, in the app and in a tab.
- **Service worker, for the offline page only.** No browser needs one to install: Chrome has installed apps without one since version 108 on Android and 112 on desktop, and Safari never required one. iam's worker exists only to show the offline page. It runs on the issuer host, so it does as little as possible:
  - **File:** `/sw.js`, scope `/`, served like the other top-level files with `Cache-Control: no-cache` and `Content-Type: text/javascript`, never from `assets/` with its year-long cache. It is written in TypeScript under `web/src` and built to that fixed name, with no package. About 60 lines.
  - **Registration:** the UI registers it on every page load, in a tab or in the app, wherever the browser supports service workers. A failed registration, such as in a private window, is ignored: the pages work without the worker.
  - **What it handles:** only `GET` navigations to UI pages. For every other request it doesn't call `respondWith`, so the browser fetches as if there were no worker: subresources, the UI's `fetch` calls, form POSTs and every server path. The server paths are `spa.go`'s list: `/api/*`, `/.well-known/*`, `/authorize`, `/token`, `/userinfo`, `/jwks.json`, `/logout`, `/healthz` and `/readyz`. A path with a percent-encoded character is left to the browser too, because Go decodes it before routing (`/%61uthorize` is `/authorize`). So an app's sign-in, silent renewal and logout never pass through the worker. A test keeps the worker's list equal to `spa.go`'s (NAV §8).
  - **How:** a UI-page navigation goes to the network unchanged. There is no navigation preload: browsers would send the preload for every navigation, including the `/authorize` and `/logout` ones the worker leaves to the browser, so those would reach the server twice. The response comes back as it was, whatever its status: a 404, or a 502 from Traefik, shows as it does today. Only when the network fails (no connection, a DNS failure, a refused connection) does the worker answer, with the offline page.
  - **It stores nothing:** no Cache Storage, IndexedDB or other storage. The offline page is built from constants in the worker.
  - **No other events:** no `push`, `sync`, `periodicsync` or `message` handlers.
  - **Updates:** it calls `skipWaiting()` and `clients.claim()`, so a release's worker takes over at once. Browsers check `/sw.js` for a new version on navigations, at least once a day.
  - **Removal:** if the worker ever has to go, a release ships a `/sw.js` that unregisters itself, and the UI stops registering it. Deleting `/sw.js` isn't enough, because browsers keep a worker whose script can't be fetched. `docs/runbooks.md` describes this.
- **The offline page:**
  - Its text, written to LANG §5.7 (one-letter Polish words keep their no-break space):

    | | English | Polish |
    |---|---|---|
    | Title | No connection · iam | Brak połączenia · iam |
    | Heading | Can't reach iam | Nie można połączyć się z iam |
    | Text | Check your connection and try again. | Sprawdź połączenie z internetem i spróbuj ponownie. |
    | Link | Try again | Spróbuj ponownie |

  - **Language:** the LANG §5.1 rule over the worker's own `navigator.languages`, with `<html lang>` set to match. The messages are one catalog with an `en` and a `pl` entry, checked by the compiler and by the literal-text check like every other (LANG §5.3, §8).
  - **Way on:** "Try again" is a link to the same address (`href=""`), so it reloads the page the user wanted, with no script. It takes the place of NAV §5.5's Home link.
  - **Look:** iam's card in both colour schemes, from one small stylesheet inside the page. Its colours are copies of the theme variables, kept equal by the NAV §8 test like the manifest's.
  - **Response:** status `503`, `Cache-Control: no-store`, and the PRD §6 headers with a CSP that allows only that stylesheet, by its hash: `default-src 'none'; style-src 'sha256-…'; base-uri 'none'; frame-ancestors 'none'`. Nothing from the request appears in it, not even the URL.
  - **Accessibility:** one `<h1>`, the link, WCAG 2.2 AA contrast in both schemes, and no sideways scrolling from 320 px (NAV §5.6).
- **Apps' sign-in and logout don't change.** `/authorize`, `/token`, `/logout` and the pages of an app's flow behave the same whether or not iam is installed.
  - The flow stays in the app's tab when the app redirects that tab to iam, as `docs/integration.md` already says. Silent renewal in a hidden iframe isn't affected.
  - Since Chrome 139 on desktops, a link click that opens a new tab, if the link is inside an installed app's scope, opens in the app's window instead (Chrome's "navigation capturing"). A same-tab navigation is not captured. Later Chrome versions may also capture some pop-ups (`window.open`). On Android, links from other apps can open in the installed app. So an app that starts sign-in or logout from a link that opens a new tab, or from a pop-up, could see the flow open in iam's window. It still completes, since the browser's cookies are shared, but it ends there, not in the app's tab. Only the user can opt out, in the app's settings: the manifest's `launch_handler` only picks which app window a captured link uses. The owner accepted this (NAV §10).
  - **Safari:** on iPhone and iPad nothing captures links into a Home Screen app. Links in Safari stay in Safari, and links in other apps open the browser, because iOS hands links only to native apps (Universal Links). An app's sign-in and logout always run in Safari, in another browser, or in the app's own browser sheet (`ASWebAuthenticationSession`), with that browser's iam session. The Home Screen app's separate session (above) gives apps no SSO, and signing out in it signs no app out. On macOS, whether a Dock app takes links clicked in other Mac apps is checked by hand before tagging (NAV §8). If it does, a flow started that way can fail there, because the Dock app stops sharing cookies with Safari once it is added. An app that redirects its own tab, as `docs/integration.md` says, is not affected.
  - `docs/integration.md` gains two lines: start sign-in and logout by redirecting the current tab, not with a new tab or a pop-up; native apps open them in an in-app browser tab (Android Custom Tabs, `ASWebAuthenticationSession`), as RFC 8252 §6 recommends.
- **PWA requirements and where they are met:**

  | Requirement | Met by |
  |---|---|
  | Served over HTTPS | PRD §8: iam terminates TLS, with HSTS (PRD §6) |
  | A linked web app manifest | `/manifest.webmanifest`, above |
  | `name` or `short_name` | Both, `"iam"` |
  | Icons of 192 and 512 px | `icon-192.png` and `icon-512.png`, plus a maskable 512 for Android's icon shapes |
  | `start_url` that loads | `/`, home routing (NAV §5.1) |
  | `display` of `standalone`, `fullscreen` or `minimal-ui` | `standalone` |
  | `prefer_related_applications` absent or `false` | Absent |
  | A stable `id` and `scope` | Both `/` |
  | Theme and background colours | Manifest, plus `theme-color` per scheme |
  | iPhone and iPad icon and name | `apple-touch-icon.png` and `apple-mobile-web-app-title` |
  | Viewport and reflow | The existing viewport tag, NAV §5.6 |
  | The CSP allows the manifest and icons | `default-src 'self'` covers `manifest-src` and `img-src`, unchanged |
  | Service worker with a fetch handler | `/sw.js`, for the offline page only (above). No target browser requires it to install. |
  | An offline experience | iam's offline page, in both languages |

## 6. Security

- Authentication, sessions, OIDC and tokens don't change. `/api/logout` doesn't change.
- `GET /api/me` returns only the caller's own username, admin flag and session end, over a live session, with `no-store`. It gets negative tests: no cookie, expired session, ended session, disabled user, `admin: false` for a non-admin, and a non-GET method refused.
- **Losing the admin role takes effect at the next request, whatever the UI shows.** After the role is revoked (or the user is disabled or deleted), every `/api/admin/*` read and write is refused, even from a page that is still open and still shows "Admin" (NAV §11). A refused write changes nothing and adds no audit entry. v0.1.0 already checks the role on every request (PRD §5.6). What's new are negative tests that don't reload the page.
- Home routing has fixed destinations (`/passkeys`, `/login`). No URL parameter picks where the browser goes, so there is no open redirect. This is one reason "return after re-login" is a non-goal.
- The CSP is unchanged: no inline script or style. The stacked-table labels come from `data-*` attributes through the stylesheet.
- **Installable app (NAV §5.10):**
  - It adds public static files, `<meta>`/`<link>` tags and the service worker: no endpoint, cookie or storage. The CSP doesn't change: `default-src 'self'` already allows a same-origin manifest, icons and worker.
  - **The worker** is the only script that can sit in front of iam's pages, so it is held to UI-page `GET` navigations. It never sees `/authorize`, `/token`, `/userinfo`, `/logout`, `/.well-known/*` or `/api/*`, so it can't read or change codes, tokens, session state or API data. It passes responses through unchanged and stores nothing, so it can't serve an old build after a release or one user's page to another. Caching stays as in PRD §6 and §7.
  - Its offline page shows nothing from the request, and its CSP allows only its own stylesheet, by hash.
  - A release can remove it (NAV §5.10). Run `/security-review` on it before merge.
  - `id`, `start_url` and `scope` are fixed paths with no parameters, so the manifest adds no redirect target.
  - The manifest takes no data in from outside: no share target, protocol or file handlers, and no launch handler.
  - The app window has no address bar. Passkeys are bound to iam's host (PRD §8), so a look-alike window on another host can't get an assertion for iam, installed or not.
  - On iPhone and iPad the home-screen app's session is separate from Safari's (NAV §5.10). Signing out in one leaves the other signed in, as with a second browser. Admin "end sessions" ends both (PRD §5.7).

## 7. Constraints

- **Dependencies (PRD §7):** still exactly three Go modules and the same npm allowlist. React Router's `NavLink` and nested routes are enough.
- **Size:** the sign-in route stays under 200 KB gzipped (87.19 KB in v0.1.0). The bar loads with the lazily loaded signed-in routes. Only the home routing and the home link are in the sign-in bundle.
- **YAGNI (PRD §3):** no new table, column, setting, env var, claim or scope. The only new endpoint is NAV §5.3.
- **Installable app (NAV §5.10):** no npm package (no PWA plugin or Workbox) and no Go module. The manifest and the worker are written by hand. The only Go change is the manifest's content type. `/sw.js` and the manifest are static files, not endpoints. The sign-in bundle grows only by the worker's registration, a few lines. The worker is its own file of a few KB, and the binary grows by it and the icons, a few tens of KB.

## 8. Testing and acceptance

- **Go:** table tests for `GET /api/me`, covering NAV §5.3 and §6, with `session_ends_at` equal to creation + 7 days. After a revoke, an admin write handler answers 403 and leaves the database and the audit log unchanged.
- **E2E**, on the existing chromium, firefox and webkit projects:
  - `/` goes to `/passkeys` when signed in and `/login` when not. A direct `/login` with a session goes to `/passkeys`. A direct sign-in lands on `/passkeys`.
  - Specs that wait for the removed "Signed in" heading are updated (`login`, `enroll`, `ceremony`, `logout`, `fixtures.ts`).
  - The bar appears on `/passkeys` and on each admin page and nowhere else. "Admin" shows only for admins, and the username is shown. `aria-current` is correct, and focus is on the `<h1>` after each bar link.
  - "Sign out" lands on `/signed-out`. Afterwards `/passkeys` goes to `/login`, and the audit log has the logout entry.
  - The "Home" link is on every NAV §5.5 page and lands on the right place signed in and signed out. It is absent from `/login?request=…`, the second-passkey prompt, `/sign-out` and a direct `/login`. `/signed-out` has only "Sign in again".
  - With an admin page open and no reload, revoke that user's admin role from another browser. The next write is refused with "This needs the admin role on iam.", and nothing changes. The next read is refused too.
  - My passkeys shows the session end matching `session_ends_at`, and admin pages don't show it.
  - With a bar page and a page without the bar open, emulate the system switching light → dark → light. Each time, the page, card, bar and buttons change colour without a reload. The QR code stays dark on white.
- **Narrow:** one Playwright Chromium project with no device emulation, run at 320 px and 390 px wide. It visits every page in the states above and checks:
  - the document doesn't scroll sideways;
  - every visible interactive element is at least 24×24 px, and the bar items at least 44 px tall;
  - every bar item is inside the viewport;
  - the admin tables use the stacked layout;
  - dialogs fit the viewport.
- **Gates:** every `iam-release` gate still passes, and `test/conformance/run.sh` exits 0. Its login driver uses `/login?request=…`, which doesn't change. Run `/security-review` before merge.
- **Installable app (NAV §5.10):**
  - **Go:** `GET /manifest.webmanifest` answers `200` with `Content-Type: application/manifest+json`, `Cache-Control: no-cache` and the PRD §6 headers. Each icon answers `image/png`. A method other than GET or HEAD is refused, as for every SPA file.
  - **E2E, chromium:** in a persistent profile, since Chrome never installs from an incognito one, the DevTools protocol's `Page.getInstallabilityErrors` reports no error. `Page.getAppManifest` reports no parse error, and the parsed `id`, `start_url`, `scope` and `display` are as specified.
  - **E2E, all three engines:** the manifest is valid JSON with exactly the NAV §5.10 members. Each listed icon loads as a PNG of its declared size, and the maskable icon's corners are opaque. Launching at `start_url` lands on `/passkeys` signed in and on `/login` signed out. In both schemes, each `theme-color` tag equals that scheme's `--surface`, and the manifest's colours equal the light `--surface` and `--bg`.
  - **Go:** `/sw.js` answers `200` with `text/javascript` and `no-cache`. A Go test reads the built `sw.js` and fails if its server paths differ from `spa.go`'s `serverPaths` and `serverPrefixes`.
  - **Service worker, chromium:**
    - It registers with scope `/` and controls the page after the first load.
    - Offline, a navigation to `/passkeys`, `/login` and `/admin/users` shows the offline page: in English, and in Polish with `navigator.languages` set to `pl-PL`. Each has the right `lang`, title and headers, no CSP violation, and the theme variables' colours in both schemes. Back online, "Try again" loads the page.
    - Offline, navigations to `/authorize?…` and `/logout` get no answer from the worker: the browser shows its own error.
    - Online, the responses to `/authorize`, `/logout`, `/token`, discovery, `/api/*` and the hashed assets don't come from the worker (Playwright's `response.fromServiceWorker()`). A `502` for a UI page reaches the page unchanged, not as the offline page.
    - After visiting every page, `caches.keys()` is empty and the origin has no IndexedDB database.
  - **Service worker, firefox and webkit:** it registers, and the whole existing suite passes with it active.
  - **By hand, before tagging:** install on an Android phone (Chrome), an iPhone (Safari), and a desktop (Chrome or Edge). On each: the icon and the name "iam" are right; the app opens in its own window without an address bar; sign in with a passkey, add a passkey and sign out; reopening within the session lands on My passkeys; the bar colour follows the system theme. With iam installed on the desktop, an app's sign-in and logout that redirect the app's tab complete in that tab. In airplane mode the app shows the offline page in the device's language, and "Try again" loads iam once back online. On a Mac, with Safari's Add to Dock: the app starts signed in. Note whether a link to iam clicked in another Mac app opens in Safari or in the Dock app (NAV §5.10). Note the results in `PROGRESS.md`.
  - The `iam-release` gates, conformance and `/security-review` as above.

## 9. Delivery

- Branch `navi` from `main` at `4d57408` (v0.1.0 plus a test-only fix), with one PR into `main`. It merges by squash once approved and its branch is deleted. Tag `v0.2.0` after the merge.
- The tasks are in `PLAN.md`, milestone N. The build starts only after the owner approves this PRD: `N.00` stays `[!]` until then (`BLOCKED.md`).
- **NAV §5.10:** branch `pwa` from `main` at `93b2266` (`v0.3.4`), with one PR into `main` holding this PRD change, the plan and the build. It merges by squash once approved, and its branch is deleted. Tag `v0.4.0` after the merge. The tasks go in a new `PLAN.md` milestone (milestone W). The build also updates `CLAUDE.md`, so that it describes this PRD as covering the installable app, `docs/integration.md` and `docs/runbooks.md` (NAV §5.10).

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

Owner feedback on Draft v1 (2026-12-04), giving Draft v2:
- **Link label:** the home link reads "Home".
- **`/signed-out`:** only "Sign in again", with no second home link (was open item 1).
- **Stale "Admin" link:** acceptable until the next page load. What matters is that a revoked admin can't do anything admin through the API (was open item 2; NAV §6).
- **Dark mode:** automatic, follows the system theme, and switches live when it changes (NAV §5.8).
- **Session time:** the end time is shown on My passkeys only, as a fixed line (NAV §5.9). No countdown, and the enrollment link's expiry is not shown on `/enroll`.

Owner request (2026-12-12), giving Draft v3:
- **Installable app:** iam supports PWA and installs as a standalone app, meeting every PWA requirement (NAV §5.10).

Design choices in Draft v3:
- **Where the spec lives:** this PRD, because the app window depends on its home routing (NAV §5.1), its links out of dead ends (NAV §5.5), its phone layouts (NAV §5.6) and its colour schemes (NAV §5.8). `prd-iam.md` stays frozen.
- **The browser's own install UI only:** no install button, so no script and no `beforeinstallprompt`, which only Chromium has.
- **One manifest for both languages:** the name "iam" isn't translated, so the manifest stays one static file, like `index.html` (LANG §10).

Owner answers to Draft v3 (2026-12-12), giving Draft v4:
- **Offline:** a minimal service worker that only shows a translated offline page when the network fails. It caches nothing and never handles server paths, so an app's sign-in never passes through it (was open item 1; NAV §5.10, §6). Draft v3 had recommended no worker at all.
- **Link capturing:** accepted and documented, with `scope` `/` (was open item 2). The owner asked about Safari, so NAV §5.10 now covers iPhone, iPad and macOS.
- **Splash colour:** the light `--bg`, `#f4f5f7` (was open item 3).

## 11. Open items

None. The three items in Draft v3 (offline page, link capturing, splash colour) are answered in NAV §10, and the owner approved Draft v4 on 2026-12-12.

The two items in Draft v1 were decided in §10. Kept for the record:
- The bar keeps its `/api/me` answer until the next full page load, so "Admin" can stay visible briefly after a revoke. That is accepted, because the API refuses (NAV §6).
