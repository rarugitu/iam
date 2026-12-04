// My passkeys (PRD §5.2, §5.7): a signed-in user lists, adds, renames and
// removes their own passkeys. With only one passkey the page urges adding
// a second on another device or a security key, the primary recovery path;
// that last passkey can't be removed (the API refuses too). Removing one
// asks first, and says that it signs out every other browser (PRD §5.2). The add
// ceremony is fetched before the click, so navigator.credentials.create
// runs inside the user gesture (Safari requires it), kept fresh while the
// page waits (ceremony.ts), and fetched again after every attempt, since
// each is single-use. After each change
// the list is reloaded, so it shows what the server stored. Focus never
// falls to the page body (WCAG 2.4.3): buttons stay focusable while a
// request runs (BusyButton), and after a removal, whose button is gone,
// focus moves to the list's heading. Loaded lazily
// (App.tsx): the login route stays small (PRD §7). Below the list it says
// when the session ends at the latest, from the top bar's /api/me answer
// (NAV §5.9): a fixed line, no timer and no extra request.
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { del, get, post, put } from "../api";
import { useCeremony } from "../ceremony";
import { passkeyError, registerPasskey, type CreationOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { ConfirmDialog } from "./ConfirmDialog";
import { Page } from "./Page";
import { useMe } from "./SignedIn";

type Passkey = { id: number; name: string; created_at: number };
type ListResponse = { username: string; passkeys: Passkey[] };
type BeginResponse = { options: CreationOptionsJSON };

const dateFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium" });
// The admin pages' date-time format (NAV §5.9).
const dateTimeFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });

export function MyPasskeys() {
  const me = useMe();
  const [account, setAccount] = useState<ListResponse>();
  const [busy, setBusy] = useState<"add" | "change">();
  const [editing, setEditing] = useState<number>();
  // The passkey whose removal the dialog is asking about, and its Remove
  // button.
  const [removing, setRemoving] = useState<{ key: Passkey; opener: HTMLElement }>();
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  // The passkey whose Rename button gets focus back after its form closes.
  const returnFocus = useRef<number>(undefined);
  const heading = useRef<HTMLHeadingElement>(null);

  const load = useCallback(async () => {
    setAccount(await get<ListResponse>("/api/passkeys"));
  }, []);

  // The add ceremony, prefetched and kept fresh (ceremony.ts). Its
  // excludeCredentials are the user's passkeys, so it is fetched again
  // after every change.
  const ceremony = useCeremony(
    useCallback(async () => (await post<BeginResponse>("/api/passkeys/begin", {})).options, []),
  );

  // A failed prefetch (e.g. 409 at 10 passkeys) stays quiet: the click
  // fetches again and shows the server's message.
  useEffect(() => {
    load()
      .then(() => ceremony.begin().catch(() => {}))
      .catch((err: unknown) => setError(passkeyError(err)));
  }, [load, ceremony]);

  async function change(action: () => Promise<unknown>, done: string) {
    setError("");
    setStatus("");
    try {
      await action();
      setStatus(done);
    } catch (err) {
      setError(passkeyError(err));
    }
  }

  async function add() {
    setBusy("add");
    await change(async () => {
      try {
        await registerPasskey(ceremony.take() ?? (await ceremony.fresh()), (credential) =>
          post("/api/passkeys/finish", { credential }),
        );
        await load();
      } finally {
        ceremony.begin().catch(() => {});
      }
    }, "Passkey added.");
    setBusy(undefined);
  }

  function startRename(k: Passkey) {
    setEditing(k.id);
    setDraft(k.name);
    setError("");
    setStatus("");
  }

  function closeRename(id: number) {
    returnFocus.current = id;
    setEditing(undefined);
  }

  async function rename(e: FormEvent, id: number) {
    e.preventDefault();
    setBusy("change");
    await change(async () => {
      await put(`/api/passkeys/${id}`, { name: draft });
      closeRename(id);
      await load();
    }, "Passkey renamed.");
    setBusy(undefined);
  }

  async function remove(k: Passkey) {
    setRemoving(undefined);
    setBusy("change");
    await change(async () => {
      await del(`/api/passkeys/${k.id}`);
      await load();
      ceremony.begin().catch(() => {});
    }, `${k.name} removed.`);
    setBusy(undefined);
    // Removed, the button is gone; refused, it may be (the list reloads
    // only on success). Either way the heading is a stable place.
    heading.current?.focus();
  }

  if (!account) {
    return (
      <Page title="My passkeys" error={error}>
        <p>Loading your passkeys…</p>
      </Page>
    );
  }
  const only = account.passkeys.length === 1;
  return (
    <Page title="My passkeys" error={error}>
      <p>
        Signed in as <strong>{account.username}</strong>
      </p>
      {only && (
        <div className="note" id="only-passkey">
          <p>
            <strong>Add a second passkey.</strong> You have only one, and iam has no password to fall back on. Add a
            passkey on another device or a security key, so you can still sign in if you lose this one.
          </p>
          <p>Your only passkey can't be removed.</p>
        </div>
      )}
      <h2 id="passkeys-heading" ref={heading} tabIndex={-1}>
        Your passkeys
      </h2>
      <ul className="passkeys" aria-labelledby="passkeys-heading">
        {account.passkeys.map((k) => {
          const added = new Date(k.created_at * 1000);
          return (
            <li key={k.id}>
              {editing === k.id ? (
                <form onSubmit={(e) => rename(e, k.id)}>
                  <label htmlFor="passkey-name">Passkey name</label>
                  <input
                    id="passkey-name"
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    autoComplete="off"
                    autoFocus
                  />
                  <div className="actions">
                    <BusyButton type="submit" busy={busy !== undefined}>
                      Save
                    </BusyButton>
                    <button type="button" className="secondary" onClick={() => closeRename(k.id)}>
                      Cancel
                    </button>
                  </div>
                </form>
              ) : (
                <>
                  <p className="passkey-name">{k.name}</p>
                  <p className="muted">
                    Added <time dateTime={added.toISOString()}>{dateFormat.format(added)}</time>
                  </p>
                  <div className="actions">
                    <BusyButton
                      type="button"
                      className="secondary"
                      onClick={() => startRename(k)}
                      busy={busy !== undefined}
                      ref={(el) => {
                        if (el && returnFocus.current === k.id) {
                          returnFocus.current = undefined;
                          el.focus();
                        }
                      }}
                    >
                      Rename<span className="visually-hidden"> {k.name}</span>
                    </BusyButton>
                    <BusyButton
                      type="button"
                      className="secondary"
                      onClick={(e) => setRemoving({ key: k, opener: e.currentTarget })}
                      busy={busy !== undefined}
                      disabled={only}
                      aria-describedby={only ? "only-passkey" : undefined}
                    >
                      Remove<span className="visually-hidden"> {k.name}</span>
                    </BusyButton>
                  </div>
                </>
              )}
            </li>
          );
        })}
      </ul>
      {removing && (
        <ConfirmDialog
          title={`Remove ${removing.key.name}?`}
          confirm="Remove passkey"
          opener={removing.opener}
          onConfirm={() => remove(removing.key)}
          onCancel={() => setRemoving(undefined)}
        >
          <p>You can no longer sign in with it.</p>
          <p>
            Every other browser where you are signed in, including on the device that holds it, is signed out; apps
            there notice within 10 minutes. This browser stays signed in.
          </p>
        </ConfirmDialog>
      )}
      <BusyButton type="button" onClick={add} busy={busy !== undefined}>
        {busy === "add" ? "Waiting for your passkey…" : "Add a passkey"}
      </BusyButton>
      <p className="status" role="status">
        {status}
      </p>
      {me && <SessionEnd endsAt={me.session_ends_at} />}
    </Page>
  );
}

// SessionEnd is the session's latest end (PRD §5.3): sign-in plus 7 days.
// The 8 hours are the idle timeout.
function SessionEnd({ endsAt }: { endsAt: number }) {
  const end = new Date(endsAt * 1000);
  return (
    <p className="muted session-end">
      Signed in until <time dateTime={end.toISOString()}>{dateTimeFormat.format(end)}</time>. 8 hours without activity
      signs you out sooner.
    </p>
  );
}
