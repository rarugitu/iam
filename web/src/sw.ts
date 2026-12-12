// The service worker (NAV §5.10). It exists only to show iam's offline
// page when a UI page can't be loaded. It runs on the issuer host, so it
// does as little as possible:
//   - it handles only GET navigations to UI pages; every other request,
//     and every server path (the OIDC endpoints and /api), goes to the
//     browser as if there were no worker, so an app's sign-in, silent
//     renewal and logout never pass through it;
//   - it passes responses back unchanged, whatever their status, and
//     answers only when the network fails;
//   - it stores nothing: no Cache Storage, no IndexedDB;
//   - it has no navigation preload, which would send /authorize and
//     /logout navigations to the server twice.
// It is built on its own to the fixed name /sw.js (vite.sw.config.ts).
import { lang, messages } from "./i18n";

declare const self: ServiceWorkerGlobalScope;

// The paths Go serves, never the UI: the same list as serverPaths and
// serverPrefixes in internal/server/spa.go (a Go test keeps them equal).
const serverPaths = ["/api", "/healthz", "/readyz", "/authorize", "/token", "/userinfo", "/jwks.json", "/logout"];
const serverPrefixes = ["/api/", "/.well-known/"];

// A path with a percent sign is left to the browser too: Go decodes it
// before routing, so /%61uthorize reaches /authorize there.
function isServerPath(p: string): boolean {
  return p.includes("%") || serverPaths.includes(p) || serverPrefixes.some((s) => p.startsWith(s));
}

const t = messages({
  en: {
    title: "No connection · iam",
    heading: "Can't reach iam",
    text: "Check your connection and try again.",
    retry: "Try again",
  },
  pl: {
    title: "Brak połączenia · iam",
    heading: "Nie można połączyć się z iam",
    text: "Sprawdź połączenie z internetem i spróbuj ponownie.",
    retry: "Spróbuj ponownie",
  },
});

// iam's card in both colour schemes. The colours are copies of the theme
// variables in styles.css (offline.spec.ts keeps them equal).
const style =
  ":root{color-scheme:light dark;--bg:#f4f5f7;--surface:#ffffff;--text:#1b1d21;--muted:#555b66;--border:#d5d8de;--accent:#1f5fbf}" +
  "@media (prefers-color-scheme:dark){:root{--bg:#15171b;--surface:#1f2228;--text:#e8eaed;--muted:#a9afba;--border:#3a3f48;--accent:#8ab4f8}}" +
  "*{box-sizing:border-box}" +
  'body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem;background:var(--bg);color:var(--text);font:1rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}' +
  "main{width:100%;max-width:26rem;padding:2rem;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow-wrap:anywhere}" +
  "h1{margin:0 0 1rem;font-size:1.5rem;line-height:1.25}" +
  "p{margin:0 0 1rem;color:var(--muted)}" +
  "a{display:inline-flex;align-items:center;min-height:2.75rem;color:var(--accent)}";

// The page has no script, and nothing from the request appears in it.
// "Try again" (href="") reloads the address the user asked for.
const page =
  `<!doctype html><html lang="${lang}"><head><meta charset="utf-8">` +
  '<meta name="viewport" content="width=device-width, initial-scale=1">' +
  '<meta name="color-scheme" content="light dark">' +
  `<title>${t.title}</title><style>${style}</style></head>` +
  `<body><main><h1>${t.heading}</h1><p>${t.text}</p><a href="">${t.retry}</a></main></body></html>`;

// The CSP allows only the stylesheet above, by its hash.
let csp: Promise<string> | undefined;
function policy(): Promise<string> {
  csp ??= crypto.subtle.digest("SHA-256", new TextEncoder().encode(style)).then((d) => {
    const hash = btoa(String.fromCharCode(...new Uint8Array(d)));
    return `default-src 'none'; style-src 'sha256-${hash}'; base-uri 'none'; frame-ancestors 'none'`;
  });
  return csp;
}

async function offline(): Promise<Response> {
  return new Response(page, {
    status: 503,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": await policy(),
      // Browsers ignore HSTS from a worker; it is here only so the
      // page carries the same PRD §6 headers as every other.
      "Strict-Transport-Security": "max-age=63072000",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

// A release's worker takes over at once: it holds no state to hand over.
self.addEventListener("install", () => {
  void self.skipWaiting();
});
self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.mode !== "navigate" || req.method !== "GET" || isServerPath(new URL(req.url).pathname)) {
    return;
  }
  event.respondWith(fetch(req).catch(() => offline()));
});
