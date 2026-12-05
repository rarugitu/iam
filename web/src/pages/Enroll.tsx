// Enrollment and re-enrollment links (PRD §5.2): /enroll#<token>. The
// token stays in the fragment, so it never reaches server or proxy logs;
// the page sends it only in API request bodies. It shows the username
// being enrolled and ends signed in. Every state ends with Home (NAV §5.5).
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import { ApiError, post } from "../api";
import { useCeremony } from "../ceremony";
import { newPasskeyName, passkeyError, registerPasskey, type CreationOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { Page } from "./Page";

type BeginResponse = {
  username: string;
  kind: "enroll" | "reenroll";
  options: CreationOptionsJSON;
};

const invalidLink = "This link is invalid or has expired. Ask an administrator for a new one.";

export function Enroll() {
  const [token] = useState(() => window.location.hash.slice(1));
  const [link, setLink] = useState<BeginResponse>();
  const [linkError, setLinkError] = useState(token ? "" : invalidLink);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");

  // The ceremony fetches the username and a fresh registration ceremony,
  // kept fresh while the page waits (ceremony.ts), so a stale one never
  // makes a passkey the server then refuses. A 404 means the link is
  // unusable; any other error leaves it to retry.
  const ceremony = useCeremony(
    useCallback(async () => {
      try {
        const res = await post<BeginResponse>("/api/enroll/begin", { token });
        setLink(res);
        return res;
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          setLink(undefined);
          setLinkError(err.message);
        }
        throw err;
      }
    }, [token]),
  );

  // Pasting another link into the same tab changes only the fragment,
  // which the browser treats as an in-page navigation: start over with the
  // new token.
  useEffect(() => {
    const reload = () => window.location.reload();
    window.addEventListener("hashchange", reload);
    return () => window.removeEventListener("hashchange", reload);
  }, []);

  useEffect(() => {
    if (token) {
      ceremony.begin().catch((err: unknown) => setError(passkeyError(err)));
    }
  }, [token, ceremony]);

  async function register() {
    setBusy(true);
    setError("");
    try {
      await registerPasskey((ceremony.take() ?? (await ceremony.fresh())).options, (credential) =>
        post("/api/enroll/finish", { token, credential, name: newPasskeyName }),
      );
      setDone(true);
    } catch (err) {
      setError(passkeyError(err));
      ceremony.begin().catch(() => {});
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <Page title="Passkey registered" focusHeading homeLink>
        <p>
          Your passkey for <strong>{link?.username}</strong> is registered and you are signed in.
        </p>
        <p>
          <Link to="/passkeys">Add a second passkey</Link> on another device or a security key, so you can still
          sign in if you lose this one.
        </p>
      </Page>
    );
  }
  if (linkError) {
    return <Page title="Link not usable" error={linkError} homeLink />;
  }
  if (!link) {
    return (
      <Page title="Register a passkey" error={error} homeLink>
        <p>Checking your link…</p>
      </Page>
    );
  }
  return (
    <Page title={link.kind === "reenroll" ? "Replace your passkeys" : "Register a passkey"} error={error} homeLink>
      <p>
        Account: <strong>{link.username}</strong>
      </p>
      {link.kind === "reenroll" && (
        <p>Registering a new passkey removes all of this account's existing passkeys and signs out its sessions.</p>
      )}
      <BusyButton type="button" onClick={register} busy={busy}>
        {busy ? "Waiting for your passkey…" : "Create a passkey"}
      </BusyButton>
    </Page>
  );
}
