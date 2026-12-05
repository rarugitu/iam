// The logout confirmation page (PRD §5.3, §5.7). /logout sends the browser
// here when the app didn't send an id_token_hint for the signed-in user, so
// that a link from another site can't sign anyone out. The query carries
// the post-logout redirect /logout accepted; the server checks it again.
// "Sign out" ends the iam session and follows the redirect it returns.
import { useState } from "react";
import { useSearchParams } from "react-router";
import { post } from "../api";
import { messages } from "../i18n";
import { BusyButton } from "./BusyButton";
import { Page } from "./Page";

const t = messages({
  en: {
    title: "Sign out of iam?",
    asked: "An application asked iam to sign you out. If you didn't ask to sign out, close this page.",
    signingOut: "Signing out…",
    signOut: "Sign out",
  },
  pl: {
    title: "Wylogować się z\u00a0iam?",
    asked: "Aplikacja poprosiła iam o\u00a0wylogowanie Cię. Jeśli to nie Ty prosisz o\u00a0wylogowanie, zamknij tę stronę.",
    signingOut: "Wylogowywanie…",
    signOut: "Wyloguj się",
  },
});

type LogoutResponse = { redirect: string };

export function SignOut() {
  const [params] = useSearchParams();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function signOut() {
    setBusy(true);
    setError("");
    try {
      const res = await post<LogoutResponse>("/api/logout", {
        client_id: params.get("client_id") ?? "",
        post_logout_redirect_uri: params.get("post_logout_redirect_uri") ?? "",
        state: params.get("state") ?? "",
      });
      window.location.assign(res.redirect);
      // stay busy while the browser leaves
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <Page title={t.title} error={error}>
      <p>{t.asked}</p>
      <BusyButton type="button" onClick={signOut} busy={busy}>
        {busy ? t.signingOut : t.signOut}
      </BusyButton>
    </Page>
  );
}
