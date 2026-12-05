// The frame of the signed-in pages, My passkeys and the admin pages: the
// top bar (NAV §5.2) above the page. It asks GET /api/me once, when the bar
// first appears, and keeps the answer while the user moves between these
// pages; a full page load asks again (NAV §5.2, §11). A 401 goes to the
// login page like any API call. The pages read the answer through the
// outlet context (My passkeys shows the session end, NAV §5.9). Loaded
// lazily with those pages, so the login route stays small (PRD §7).
import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useOutletContext } from "react-router";
import { get, post } from "../api";
import { messages } from "../i18n";
import { mePath, type Me } from "../me";
import { BusyButton } from "./BusyButton";

const t = messages({
  en: {
    main: "Main",
    myPasskeys: "My passkeys",
    admin: "Admin",
    signedInAs: "Signed in as ",
    signingOut: "Signing out…",
    signOut: "Sign out",
  },
  pl: {
    main: "Główna",
    myPasskeys: "Moje klucze dostępu",
    admin: "Administracja",
    signedInAs: "Zalogowano jako ",
    signingOut: "Wylogowywanie…",
    signOut: "Wyloguj się",
  },
});

type LogoutResponse = { redirect: string };

export function SignedIn() {
  const [me, setMe] = useState<Me>();
  const [signingOut, setSigningOut] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    // Any other failure leaves the bar without a name and Admin; the page
    // below reports its own errors.
    get<Me>(mePath)
      .then(setMe)
      .catch(() => {});
  }, []);

  // Sign out of iam (NAV §5.4): the existing logout with no app ends the
  // session and answers the signed-out page. No confirmation: the request
  // is same-origin, and http.CrossOriginProtection refuses it from any
  // other site (PRD §6).
  async function signOut() {
    setSigningOut(true);
    setError("");
    try {
      const res = await post<LogoutResponse>("/api/logout", {});
      window.location.assign(res.redirect);
      // stay busy while the browser leaves
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setSigningOut(false);
    }
  }

  return (
    <>
      <header className="topbar">
        {/* Home for a signed-in user is My passkeys (NAV §5.1). */}
        <Link to="/passkeys" className="home">
          iam
        </Link>
        <nav aria-label={t.main}>
          <NavLink to="/passkeys">{t.myPasskeys}</NavLink>
          {me?.admin && <NavLink to="/admin">{t.admin}</NavLink>}
        </nav>
        <div className="account">
          <span className="username">
            {me && (
              <>
                <span className="visually-hidden">{t.signedInAs}</span>
                {me.username}
              </>
            )}
          </span>
          <BusyButton type="button" className="secondary" onClick={signOut} busy={signingOut}>
            {signingOut ? t.signingOut : t.signOut}
          </BusyButton>
        </div>
        {/* Inserted only on a failure, so each page keeps one alert region of
            its own; an inserted alert is announced. */}
        {error && (
          <p className="topbar-error error" role="alert">
            {error}
          </p>
        )}
      </header>
      <Outlet context={me} />
    </>
  );
}

// useMe gives a page inside SignedIn the bar's /api/me answer, undefined
// until it arrives.
export function useMe(): Me | undefined {
  return useOutletContext<Me | undefined>();
}
