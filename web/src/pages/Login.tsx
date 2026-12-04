// Usernameless passkey login (PRD §5.2). The options are fetched before
// the click so navigator.credentials.get runs inside the user gesture
// (Safari requires it); after any failure a fresh ceremony is fetched,
// since each one is single-use (PRD §5.2). Opened by /authorize as
// /login?request=<id>, it sends the ID with the assertion and then follows
// the redirect the server returns: back to the app with a code, or to the
// error page (PRD §5.4). A user with a single passkey first sees the
// prompt to add a second one (SecondPasskey, PRD §5.2).
import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { post } from "../api";
import { getPasskey, passkeyError, type RequestOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { Page } from "./Page";
import { SecondPasskey } from "./SecondPasskey";

type BeginResponse = { options: RequestOptionsJSON };
type FinishResponse = { redirect?: string; nudge?: boolean } | undefined;

export function Login() {
  const [params] = useSearchParams();
  const request = params.get("request") ?? "";
  const [options, setOptions] = useState<RequestOptionsJSON>();
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [nudge, setNudge] = useState(false);
  const [error, setError] = useState("");

  const begin = useCallback(async () => {
    const res = await post<BeginResponse>("/api/login/begin", {});
    setOptions(res.options);
    return res.options;
  }, []);

  useEffect(() => {
    begin().catch((err: unknown) => setError(passkeyError(err)));
  }, [begin]);

  async function signIn() {
    setBusy(true);
    setError("");
    try {
      const credential = await getPasskey(options ?? (await begin()));
      setOptions(undefined);
      const res = await post<FinishResponse>("/api/login/finish", request ? { credential, request } : { credential });
      if (res?.redirect) {
        window.location.assign(res.redirect);
        return; // stay busy while the browser leaves
      }
      if (res?.nudge) {
        setNudge(true);
        return;
      }
      setDone(true);
    } catch (err) {
      setError(passkeyError(err));
      setOptions(undefined);
      begin().catch(() => {});
      setBusy(false);
    }
  }

  if (nudge) {
    return <SecondPasskey request={request} />;
  }
  if (done) {
    return (
      <Page title="Signed in" focusHeading>
        <p>You are signed in to iam.</p>
        <p>
          <Link to="/passkeys">Manage your passkeys</Link>
        </p>
        <p>
          <Link to="/admin/users">Administration</Link> <span className="muted">(admins only)</span>
        </p>
      </Page>
    );
  }
  return (
    <Page title="Sign in" error={error}>
      <p>Use the passkey on this device, your phone or a security key.</p>
      <BusyButton type="button" onClick={signIn} busy={busy}>
        {busy ? "Waiting for your passkey…" : "Sign in with a passkey"}
      </BusyButton>
    </Page>
  );
}
