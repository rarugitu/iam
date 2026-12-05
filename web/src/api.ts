// The one fetch wrapper for iam's private JSON API (PRD §5.7). Requests are
// same-origin, so http.CrossOriginProtection lets them through without a
// token; the session cookie travels automatically.
import { codeText, somethingWentWrong } from "./errors";
import { messages } from "./i18n";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const t = messages({
  en: {
    unreachable: "iam could not be reached. Check your connection and try again.",
    sessionEnded: "Your session has ended. Please sign in again.",
  },
  pl: {
    unreachable: "Nie udało się połączyć z\u00a0iam. Sprawdź połączenie i\u00a0spróbuj ponownie.",
    sessionEnded: "Sesja się zakończyła. Zaloguj się ponownie.",
  },
});

// request sends a same-origin request, with body as JSON when given, and
// returns the decoded JSON response, or undefined for 204. Errors carry
// the text for the server's {"error": "<code>"} in the page's language
// (LANG §5.4). A 401 means the session ended: the browser goes to the
// login page, unless a sign-out is under way (see logout).
export function request<T>(method: "GET" | "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<T> {
  return send<T>(method, path, body, true);
}

// getIfSignedIn is get for pages that work signed in or not (NAV §5.1): a
// 401 only means there is no session, so it gives undefined and stays on
// the page.
export async function getIfSignedIn<T>(path: string): Promise<T | undefined> {
  try {
    return await send<T>("GET", path, undefined, false);
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      return undefined;
    }
    throw err;
  }
}

// signingOut is set from the moment logout starts. The session ends then,
// so a request the page still has in flight may come back 401; sending the
// browser to /login for it would cut into the sign-out's own redirect,
// which is where the browser must go (NAV §5.4, PRD §5.3).
let signingOut = false;

// logout ends the session (POST /api/logout, which never answers 401) and
// returns where the browser goes next: /signed-out, or an app's
// post-logout redirect URI. Both sign-out buttons use it.
export async function logout(body: {
  client_id?: string;
  post_logout_redirect_uri?: string;
  state?: string;
}): Promise<string> {
  signingOut = true;
  try {
    return (await request<{ redirect: string }>("POST", "/api/logout", body)).redirect;
  } catch (err) {
    signingOut = false;
    throw err;
  }
}

async function send<T>(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  body: unknown,
  signInOn401: boolean,
): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(0, t.unreachable);
  }
  if (res.status === 401) {
    if (signInOn401 && !signingOut) {
      window.location.assign("/login");
    }
    throw new ApiError(401, t.sessionEnded);
  }
  if (!res.ok) {
    throw new ApiError(res.status, await errorMessage(res));
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export function get<T>(path: string): Promise<T> {
  return request<T>("GET", path);
}

export function post<T>(path: string, body: unknown): Promise<T> {
  return request<T>("POST", path, body);
}

export function put<T>(path: string, body: unknown): Promise<T> {
  return request<T>("PUT", path, body);
}

export function del<T>(path: string): Promise<T> {
  return request<T>("DELETE", path);
}

async function errorMessage(res: Response): Promise<string> {
  try {
    const data: unknown = await res.json();
    if (typeof data === "object" && data !== null && "error" in data && typeof data.error === "string") {
      return codeText(data.error);
    }
  } catch {
    // not JSON
  }
  return somethingWentWrong;
}
