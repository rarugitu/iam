// The one fetch wrapper for iam's private JSON API (PRD §5.7). Requests are
// same-origin, so http.CrossOriginProtection lets them through without a
// token; the session cookie travels automatically.

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const fallbackMessage = "Something went wrong. Please try again.";

// request sends a same-origin request, with body as JSON when given, and
// returns the decoded JSON response, or undefined for 204. Errors carry
// the server's {"error": "..."} message, which is written for users. A 401
// means the session ended: the browser goes to the login page.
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
    throw new ApiError(0, "iam could not be reached. Check your connection and try again.");
  }
  if (res.status === 401) {
    if (signInOn401) {
      window.location.assign("/login");
    }
    throw new ApiError(401, "Your session has ended. Please sign in again.");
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
      return data.error;
    }
  } catch {
    // not JSON
  }
  return fallbackMessage;
}
