// Usernameless passkey login (PRD §5.2). The options are fetched before
// the click so navigator.credentials.get runs inside the user gesture
// (Safari requires it); after any failure a fresh ceremony is fetched,
// since each one is single-use (PRD §5.2).
import { useCallback, useEffect, useState } from "react";
import { post } from "../api";
import { getPasskey, passkeyError, type RequestOptionsJSON } from "../webauthn";
import { Page } from "./Page";

type BeginResponse = { options: RequestOptionsJSON };

export function Login() {
  const [options, setOptions] = useState<RequestOptionsJSON>();
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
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
      await post("/api/login/finish", { credential });
      setDone(true);
    } catch (err) {
      setError(passkeyError(err));
      setOptions(undefined);
      begin().catch(() => {});
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <Page title="Signed in">
        <p>You are signed in to iam.</p>
      </Page>
    );
  }
  return (
    <Page title="Sign in" error={error}>
      <p>Use the passkey on this device, your phone or a security key.</p>
      <button type="button" onClick={signIn} disabled={busy}>
        {busy ? "Waiting for your passkey…" : "Sign in with a passkey"}
      </button>
    </Page>
  );
}
