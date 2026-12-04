// My passkeys (PRD §5.2, §5.7): a signed-in user lists, adds, renames and
// removes their own passkeys. With only one passkey the page urges adding
// a second on another device or a security key, the primary recovery path;
// that last passkey can't be removed (the API refuses too). Removing one
// asks first, and says that browsers already signed in stay signed in. The add
// ceremony is fetched before the click, so navigator.credentials.create
// runs inside the user gesture (Safari requires it), and a fresh one is
// fetched after every attempt, since each is single-use. After each change
// the list is reloaded, so it shows what the server stored. Focus never
// falls to the page body (WCAG 2.4.3): buttons stay focusable while a
// request runs (BusyButton), and after a removal, whose button is gone,
// focus moves to the list's heading. Loaded lazily
// (App.tsx): the login route stays small (PRD §7).
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { del, get, post, put } from "../api";
import { createPasskey, passkeyError, type CreationOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { ConfirmDialog } from "./ConfirmDialog";
import { Page } from "./Page";

type Passkey = { id: number; name: string; created_at: number };
type ListResponse = { username: string; passkeys: Passkey[] };
type BeginResponse = { options: CreationOptionsJSON };

const dateFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium" });

export function MyPasskeys() {
  const [account, setAccount] = useState<ListResponse>();
  const [options, setOptions] = useState<CreationOptionsJSON>();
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

  // The ceremony being fetched, if any. Its cookie is the browser's only
  // ceremony, so a click during the fetch waits for it instead of starting
  // a second one whose cookie could land first and orphan the other.
  const pending = useRef<Promise<CreationOptionsJSON>>(undefined);

  // begin fetches a fresh registration ceremony. Its excludeCredentials are
  // the user's passkeys, so it is fetched again after every change.
  const begin = useCallback(() => {
    if (!pending.current) {
      setOptions(undefined);
      const p = post<BeginResponse>("/api/passkeys/begin", {}).then((res) => {
        setOptions(res.options);
        return res.options;
      });
      pending.current = p;
      p.then(
        () => (pending.current = undefined),
        () => (pending.current = undefined),
      );
    }
    return pending.current;
  }, []);

  // A failed prefetch (e.g. 409 at 10 passkeys) stays quiet: the click
  // fetches again and shows the server's message.
  useEffect(() => {
    load()
      .then(() => begin().catch(() => {}))
      .catch((err: unknown) => setError(passkeyError(err)));
  }, [load, begin]);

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
        const credential = await createPasskey(options ?? (await begin()));
        await post("/api/passkeys/finish", { credential });
        await load();
      } finally {
        begin().catch(() => {});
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
      begin().catch(() => {});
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
            Browsers already signed in, including on the device that holds it, stay signed in until you sign out there
            or the session ends, which can take up to 7 days.
          </p>
        </ConfirmDialog>
      )}
      <BusyButton type="button" onClick={add} busy={busy !== undefined}>
        {busy === "add" ? "Waiting for your passkey…" : "Add a passkey"}
      </BusyButton>
      <p className="status" role="status">
        {status}
      </p>
    </Page>
  );
}
