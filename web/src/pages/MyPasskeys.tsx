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
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { del, get, post, put } from "../api";
import { useCeremony } from "../ceremony";
import { newPasskeyName, passkeyError, registerPasskey, type CreationOptionsJSON } from "../webauthn";
import { BusyButton } from "./BusyButton";
import { ConfirmDialog } from "./ConfirmDialog";
import { Page } from "./Page";
import { useMe } from "./SignedIn";
import { date, dateTime, messages } from "../i18n";

const t = messages({
  en: {
    title: "My passkeys",
    loading: "Loading your passkeys…",
    signedInAs: (username: string) => (
      <p>
        Signed in as <strong>{username}</strong>
      </p>
    ),
    addSecond: "Add a second passkey.",
    onlyOne:
      " You have only one, and iam has no password to fall back on. Add a passkey on another device or a security key, so you can still sign in if you lose this one.",
    cantRemoveOnly: "Your only passkey can't be removed.",
    yourPasskeys: "Your passkeys",
    nameLabel: "Passkey name",
    save: "Save",
    cancel: "Cancel",
    added: (time: ReactNode) => <>Added {time}</>,
    rename: (name: string) => (
      <>
        Rename<span className="visually-hidden"> {name}</span>
      </>
    ),
    remove: (name: string) => (
      <>
        Remove<span className="visually-hidden"> {name}</span>
      </>
    ),
    removeTitle: (name: string) => `Remove ${name}?`,
    removeConfirm: "Remove passkey",
    removeNoSignIn: "You can no longer sign in with it.",
    removeSignsOut:
      "Every other browser where you are signed in, including on the device that holds it, is signed out; apps there notice within 10 minutes. This browser stays signed in.",
    waiting: "Waiting for your passkey…",
    add: "Add a passkey",
    addedDone: "Passkey added.",
    renamedDone: "Passkey renamed.",
    removedDone: (name: string) => `${name} removed.`,
    sessionEnd: (time: ReactNode) => (
      <>Signed in until {time}. 8 hours without activity signs you out sooner.</>
    ),
  },
  pl: {
    title: "Moje klucze dostępu",
    loading: "Wczytywanie kluczy dostępu…",
    signedInAs: (username) => (
      <p>
        Zalogowano jako <strong>{username}</strong>
      </p>
    ),
    addSecond: "Dodaj drugi klucz dostępu.",
    onlyOne:
      " Masz tylko jeden, a\u00a0iam nie używa haseł, więc nie ma innego sposobu logowania. Dodaj klucz dostępu na innym urządzeniu lub kluczu bezpieczeństwa, aby nadal móc się logować, jeśli stracisz ten.",
    cantRemoveOnly: "Nie można usunąć jedynego klucza dostępu.",
    yourPasskeys: "Twoje klucze dostępu",
    nameLabel: "Nazwa klucza dostępu",
    save: "Zapisz",
    cancel: "Anuluj",
    added: (time) => <>Dodano {time}</>,
    rename: (name) => (
      <>
        Zmień nazwę<span className="visually-hidden"> klucza „{name}”</span>
      </>
    ),
    remove: (name) => (
      <>
        Usuń<span className="visually-hidden"> klucz „{name}”</span>
      </>
    ),
    removeTitle: (name) => `Usunąć klucz „${name}”?`,
    removeConfirm: "Usuń klucz dostępu",
    removeNoSignIn: "Nie będzie można się nim już zalogować.",
    removeSignsOut:
      "Wszystkie inne przeglądarki, w\u00a0których trwa Twoja sesja, również na urządzeniu z\u00a0tym kluczem, zostaną wylogowane; aplikacje zauważą to w\u00a0ciągu 10 minut. Ta przeglądarka pozostanie zalogowana.",
    waiting: "Oczekiwanie na klucz dostępu…",
    add: "Dodaj klucz dostępu",
    addedDone: "Dodano klucz dostępu.",
    renamedDone: "Zmieniono nazwę klucza dostępu.",
    removedDone: (name) => `Usunięto klucz „${name}”.`,
    sessionEnd: (time) => <>Sesja trwa do {time}. Po 8 godzinach bez aktywności wygaśnie wcześniej.</>,
  },
});

type Passkey = { id: number; name: string; created_at: number };
type ListResponse = { username: string; passkeys: Passkey[] };
type BeginResponse = { options: CreationOptionsJSON };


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
          post("/api/passkeys/finish", { credential, name: newPasskeyName }),
        );
        await load();
      } finally {
        ceremony.begin().catch(() => {});
      }
    }, t.addedDone);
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
    }, t.renamedDone);
    setBusy(undefined);
  }

  async function remove(k: Passkey) {
    setRemoving(undefined);
    setBusy("change");
    await change(async () => {
      await del(`/api/passkeys/${k.id}`);
      await load();
      ceremony.begin().catch(() => {});
    }, t.removedDone(k.name));
    setBusy(undefined);
    // Removed, the button is gone; refused, it may be (the list reloads
    // only on success). Either way the heading is a stable place.
    heading.current?.focus();
  }

  if (!account) {
    return (
      <Page title={t.title} error={error}>
        <p>{t.loading}</p>
      </Page>
    );
  }
  const only = account.passkeys.length === 1;
  return (
    <Page title={t.title} error={error}>
      {t.signedInAs(account.username)}
      {only && (
        <div className="note" id="only-passkey">
          <p>
            <strong>{t.addSecond}</strong>
            {t.onlyOne}
          </p>
          <p>{t.cantRemoveOnly}</p>
        </div>
      )}
      <h2 id="passkeys-heading" ref={heading} tabIndex={-1}>
        {t.yourPasskeys}
      </h2>
      <ul className="passkeys" aria-labelledby="passkeys-heading">
        {account.passkeys.map((k) => {
          const added = new Date(k.created_at * 1000);
          return (
            <li key={k.id}>
              {editing === k.id ? (
                <form onSubmit={(e) => rename(e, k.id)}>
                  <label htmlFor="passkey-name">{t.nameLabel}</label>
                  <input
                    id="passkey-name"
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    autoComplete="off"
                    autoFocus
                  />
                  <div className="actions">
                    <BusyButton type="submit" busy={busy !== undefined}>
                      {t.save}
                    </BusyButton>
                    <button type="button" className="secondary" onClick={() => closeRename(k.id)}>
                      {t.cancel}
                    </button>
                  </div>
                </form>
              ) : (
                <>
                  <p className="passkey-name">{k.name}</p>
                  <p className="muted">
                    {t.added(<time dateTime={added.toISOString()}>{date.format(added)}</time>)}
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
                      {t.rename(k.name)}
                    </BusyButton>
                    <BusyButton
                      type="button"
                      className="secondary"
                      onClick={(e) => setRemoving({ key: k, opener: e.currentTarget })}
                      busy={busy !== undefined}
                      disabled={only}
                      aria-describedby={only ? "only-passkey" : undefined}
                    >
                      {t.remove(k.name)}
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
          title={t.removeTitle(removing.key.name)}
          confirm={t.removeConfirm}
          opener={removing.opener}
          onConfirm={() => remove(removing.key)}
          onCancel={() => setRemoving(undefined)}
        >
          <p>{t.removeNoSignIn}</p>
          <p>{t.removeSignsOut}</p>
        </ConfirmDialog>
      )}
      <BusyButton type="button" onClick={add} busy={busy !== undefined}>
        {busy === "add" ? t.waiting : t.add}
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
      {t.sessionEnd(<time dateTime={end.toISOString()}>{dateTime.format(end)}</time>)}
    </p>
  );
}
