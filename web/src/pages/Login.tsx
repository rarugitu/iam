// Usernameless passkey login (PRD §5.2). The options are fetched before
// the click so navigator.credentials.get runs inside the user gesture
// (Safari requires it), kept fresh while the page waits (ceremony.ts);
// after any failure a fresh ceremony is fetched, since each one is
// single-use (PRD §5.2). Opened by /authorize as
// /login?request=<id>, it sends the ID with the assertion and then follows
// the redirect the server returns: back to the app with a code, or to the
// error page (PRD §5.4). A user with a single passkey first sees the
// prompt to add a second one (SecondPasskey, PRD §5.2). A request with a
// loopback redirect URI always comes here, even with a session, and the
// page names its client_id and redirect host: iam can't tell which
// program on this device listens there (PRD §5.4).
// Opened directly (no request), the page is for signing in to iam itself:
// a signed-in user goes home to My passkeys without a ceremony, and so
// does a successful sign-in (NAV §5.1). An app's request never skips the
// prompt because of a session.
import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { get, post } from "../api";
import { useCeremony } from "../ceremony";
import { currentUser } from "../me";
import { messages } from "../i18n";
import { getPasskey, passkeyError, type RequestOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { Page } from "./Page";
import { SecondPasskey } from "./SecondPasskey";

type BeginResponse = { options: RequestOptionsJSON };
type FinishResponse = { redirect?: string; nudge?: boolean } | undefined;
const t = messages({
  en: {
    title: "Sign in",
    loopback: (client: string, host: string) => (
      <p>
        <strong>{client}</strong> asks you to sign in. The sign-in goes to a program on this device at{" "}
        <span className="mono">{host}</span>.
      </p>
    ),
    loopbackOnly: "Continue only if you just started that program.",
    hint: "Use the passkey on this device, your phone or a security key.",
    waiting: "Waiting for your passkey…",
    signIn: "Sign in with a passkey",
    requestFailed: "This sign-in request could not be loaded. Reload the page to try again.",
  },
  pl: {
    title: "Zaloguj się",
    loopback: (client, host) => (
      <p>
        Aplikacja <strong>{client}</strong> prosi o&nbsp;zalogowanie. Wynik logowania trafi do programu działającego
        na tym urządzeniu pod adresem <span className="mono">{host}</span>.
      </p>
    ),
    loopbackOnly: "Kontynuuj tylko wtedy, gdy ten program został przed chwilą uruchomiony przez Ciebie.",
    hint: "Użyj klucza dostępu z\u00a0tego urządzenia, telefonu lub klucza bezpieczeństwa.",
    waiting: "Oczekiwanie na klucz dostępu…",
    signIn: "Zaloguj się kluczem dostępu",
    requestFailed: "Nie udało się wczytać tego żądania logowania. Odśwież stronę, aby spróbować ponownie.",
  },
});

// Set only for a loopback request (internal/api LoginRequest).
type LoopbackApp = { client_id?: string; redirect_host?: string };

export function Login() {
  const [params] = useSearchParams();
  const request = params.get("request") ?? "";
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [nudge, setNudge] = useState(false);
  const [error, setError] = useState("");
  const [loopback, setLoopback] = useState<LoopbackApp>({});
  // For an app's request, sign-in waits until the page knows whether to
  // show the loopback notice, so nobody confirms before reading it; if
  // that can't be checked, it stays unavailable (fail closed).
  const [checked, setChecked] = useState(!request);
  // Opened directly, the page first asks whether a session exists, and
  // starts no ceremony before that: one would replace the ceremony of a
  // My passkeys tab for nothing. If iam can't say, signing in stays
  // possible.
  const [signedOut, setSignedOut] = useState(!!request);

  useEffect(() => {
    if (request) return;
    let live = true;
    currentUser()
      .catch(() => undefined)
      .then((me) => {
        if (!live) return;
        if (me) navigate("/passkeys", { replace: true });
        else setSignedOut(true);
      });
    return () => {
      live = false;
    };
  }, [request, navigate]);

  useEffect(() => {
    if (!request) return;
    get<LoopbackApp>(`/api/login/request?${new URLSearchParams({ request })}`)
      .then((app) => {
        setLoopback(app);
        setChecked(true);
      })
      .catch(() => setError(t.requestFailed));
  }, [request]);

  // Kept fresh like the add-passkey ceremonies (ceremony.ts), which it
  // replaces and which replace it: the browser has one ceremony cookie.
  const ceremony = useCeremony(
    useCallback(async () => (await post<BeginResponse>("/api/login/begin", {})).options, []),
  );

  useEffect(() => {
    if (!signedOut) return;
    ceremony.begin().catch((err: unknown) => setError(passkeyError(err)));
  }, [ceremony, signedOut]);

  async function signIn() {
    setBusy(true);
    setError("");
    try {
      const credential = await getPasskey(ceremony.take() ?? (await ceremony.fresh()));
      const res = await post<FinishResponse>("/api/login/finish", request ? { credential, request } : { credential });
      if (res?.redirect) {
        window.location.assign(res.redirect);
        return; // stay busy while the browser leaves
      }
      if (res?.nudge) {
        setNudge(true);
        return;
      }
      navigate("/passkeys", { replace: true });
    } catch (err) {
      setError(passkeyError(err));
      ceremony.begin().catch(() => {});
      setBusy(false);
    }
  }

  if (nudge) {
    return <SecondPasskey request={request} />;
  }
  return (
    <Page title={t.title} error={error}>
      {loopback.client_id && loopback.redirect_host && (
        <div className="note">
          {t.loopback(loopback.client_id, loopback.redirect_host)}
          <p>{t.loopbackOnly}</p>
        </div>
      )}
      <p>{t.hint}</p>
      <BusyButton type="button" onClick={signIn} busy={busy || !checked || !signedOut}>
        {busy ? t.waiting : t.signIn}
      </BusyButton>
    </Page>
  );
}
