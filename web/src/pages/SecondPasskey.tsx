// The single-passkey nudge on app logins (PRD §5.2, §12). A user with one
// passkey who signs in through /authorize would go straight back to the
// app and never see My passkeys, so the login page shows this first. The
// server holds the authorization request meanwhile; both ways out call
// /api/login/continue, which issues the code with the login's auth_time
// (holding restarts the request's 10-min wait from the login). The add
// ceremony is fetched before the click, so navigator.credentials.create
// runs inside the user gesture (Safari requires it), kept fresh while the
// page waits (ceremony.ts), and fetched again after a failed attempt,
// since each is single-use. Focus stays on the pressed
// button while it waits (BusyButton), and moves to "Continue to app" when
// the add button goes away after a successful add (WCAG 2.4.3).
import { useCallback, useEffect, useRef, useState } from "react";
import { post } from "../api";
import { useCeremony } from "../ceremony";
import { newPasskeyName, passkeyError, registerPasskey, type CreationOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { Page } from "./Page";

type BeginResponse = { options: CreationOptionsJSON };
type ContinueResponse = { redirect: string };

export function SecondPasskey({ request }: { request: string }) {
  const [busy, setBusy] = useState<"add" | "continue">();
  const [added, setAdded] = useState(false);
  const [error, setError] = useState("");
  const toAppButton = useRef<HTMLButtonElement>(null);

  const ceremony = useCeremony(
    useCallback(async () => (await post<BeginResponse>("/api/passkeys/begin", {})).options, []),
  );

  // A failed prefetch stays quiet: the click fetches again and shows the
  // server's message.
  useEffect(() => {
    ceremony.begin().catch(() => {});
  }, [ceremony]);

  async function toApp() {
    setBusy("continue");
    setError("");
    try {
      const res = await post<ContinueResponse>("/api/login/continue", { request });
      window.location.assign(res.redirect);
      // stay busy while the browser leaves
    } catch (err) {
      setError(passkeyError(err));
      setBusy(undefined);
    }
  }

  async function add() {
    setBusy("add");
    setError("");
    try {
      await registerPasskey(ceremony.take() ?? (await ceremony.fresh()), (credential) =>
        post("/api/passkeys/finish", { credential, name: newPasskeyName }),
      );
    } catch (err) {
      setError(passkeyError(err));
      ceremony.begin().catch(() => {});
      setBusy(undefined);
      return;
    }
    toAppButton.current?.focus();
    setAdded(true);
    await toApp();
  }

  return (
    <Page title="Add a second passkey" error={error} focusHeading>
      <p>
        You have only one passkey, and iam has no password to fall back on. Add a passkey on another device or a
        security key, so you can still sign in if you lose this one.
      </p>
      {!added && (
        <BusyButton type="button" onClick={add} busy={busy !== undefined}>
          {busy === "add" ? "Waiting for your passkey…" : "Add a second passkey"}
        </BusyButton>
      )}
      <p className="status" role="status">
        {added ? "Passkey added." : ""}
      </p>
      <BusyButton type="button" className="secondary" onClick={toApp} busy={busy !== undefined} ref={toAppButton}>
        {busy === "continue" ? "Returning to the app…" : "Continue to app"}
      </BusyButton>
    </Page>
  );
}
