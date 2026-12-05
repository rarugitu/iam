// The signed-in user (NAV §5.3): GET /api/me, for the top bar (NAV §5.2),
// home routing (NAV §5.1) and the session end on My passkeys (NAV §5.9).
import { getIfSignedIn } from "./api";

export type Me = {
  username: string;
  // admin on iam: only decides whether the bar links to the admin pages.
  // The server checks every admin request itself (NAV §6).
  admin: boolean;
  // The session's latest end, unix seconds: sign-in plus 7 days.
  session_ends_at: number;
};

export const mePath = "/api/me";

// currentUser asks who is signed in, for pages that work either way:
// undefined means nobody is.
export function currentUser(): Promise<Me | undefined> {
  return getIfSignedIn<Me>(mePath);
}
