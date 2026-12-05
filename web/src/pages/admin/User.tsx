// Admin: one user (PRD §5.1, §5.2, §5.3, §5.6, §5.7). Edit the description,
// disable or re-enable, issue an enrollment or re-enroll link (copyable,
// with QR), remove single passkeys (not an active user's only one: §5.1
// has no active user without a passkey, so the page points to a re-enroll
// link; removing one signs the user out everywhere else, PRD §5.2), end all
// sessions, grant and revoke roles, delete. Which actions
// show depends on the status (§5.1 lifecycle); the server enforces every
// rule, including the last-admin one, and its message is shown. The page
// reloads the user after each change, so it shows what the server stored.
// Loaded lazily (App.tsx).
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link as RouterLink, useNavigate, useParams } from "react-router";
import { del, get, post, put } from "../../api";
import { codeText } from "../../errors";
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import {
  apiClientsPath,
  apiUserPath,
  builtInClient,
  clientPath,
  errorText,
  statusLabel,
  usersPath,
  type Assignment,
  type Client,
  type Link,
  type Passkey,
  type User,
} from "./admin";
import { date, messages } from "../../i18n";
import { ConfirmDialog } from "../ConfirmDialog";
import { LinkPanel } from "./LinkPanel";

const t = messages({
  en: {
    role: (role: string, client: string) => `${role} on ${client}`,
    roleItem: (role: ReactNode, client: ReactNode) => (
      <>
        {role} on {client}
      </>
    ),
    title: "User",
    allUsers: "All users",
    loading: "Loading the user…",
    descriptionSaved: "Description saved.",
    linkIssued: "Link issued. Any earlier unused link no longer works.",
    passkeyRemoved: (name: string) => `${name} removed.`,
    granted: (username: string, role: string) => `${username} now has ${role}.`,
    revoked: (username: string, role: string) => `${username} no longer has ${role}.`,
    sessionsEnded: (username: string) => `${username}'s sessions ended.`,
    disabled: (username: string) => `${username} disabled.`,
    enabled: (username: string) => `${username} re-enabled.`,
    confirmDelete: (username: string) =>
      `Delete ${username} with their passkeys, sessions, link and roles? This can't be undone.`,
    status: "Status",
    subject: "Subject (sub)",
    description: "Description",
    saveDescription: "Save description",
    linkHeading: "Sign-in link",
    enrollHelp: "An enrollment link lets the user register their first passkey. It is valid for 24 hours.",
    reenrollHelp:
      "A re-enroll link is for a user who lost their passkeys. It is valid for 1 hour; using it deletes all of their passkeys and sessions.",
    issuingRevokes: "Issuing a link revokes any earlier unused one.",
    issueEnroll: "Issue enrollment link",
    issueReenroll: "Issue re-enroll link",
    passkeys: "Passkeys",
    onlyPasskey: (username: string) =>
      `This is ${username}'s only passkey, so it can't be removed. If they lost it, issue a re-enroll link instead; if it may be stolen, disable the user first.`,
    noPasskeys: "No passkeys.",
    added: (time: ReactNode) => <>Added {time}</>,
    removePasskey: (name: string) => (
      <>
        Remove<span className="visually-hidden"> passkey {name}</span>
      </>
    ),
    removeTitle: (name: string, username: string) => `Remove the passkey "${name}" of ${username}?`,
    removeConfirm: "Remove passkey",
    removeNoSignIn: (username: string) => `${username} can no longer sign in with it.`,
    removeSignsOut: (username: string) =>
      `Every other browser signed in as ${username}, including on the device that holds it, is signed out; apps notice within 10 minutes.`,
    removeLast: (username: string) =>
      `It is their only passkey: re-enabling ${username} then makes them invited, and they need a new enrollment link.`,
    roles: "Roles",
    rolesHelp: (builtIn: string) =>
      `Tokens for a client carry the roles the user holds on that client, from the next token (within 10 minutes). Admin on ${builtIn} gives access to this administration at once.`,
    noRoles: "No roles.",
    revoke: (role: string) => (
      <>
        Revoke<span className="visually-hidden"> {role}</span>
      </>
    ),
    rolesFailed: "The roles to grant couldn't be loaded. Reload the page to try again.",
    noOtherRoles: (link: ReactNode) => <>No other roles to grant. Create roles on a client's page under {link}.</>,
    clientsAndRoles: "Clients and roles",
    roleToGrant: "Role to grant",
    chooseRole: "Choose a role…",
    grant: "Grant role",
    access: "Access",
    endSessions: "End all sessions",
    enable: "Re-enable user",
    disable: "Disable user",
    delete: "Delete user",
    accessHelp:
      "Disabling ends the user's sessions and revokes their unused link. Ending sessions signs them out everywhere; apps notice within 10 minutes.",
  },
  pl: {
    role: (role, client) => `${role} w\u00a0kliencie ${client}`,
    roleItem: (role, client) => (
      <>
        {role} w&nbsp;kliencie {client}
      </>
    ),
    title: "Użytkownik",
    allUsers: "Wszyscy użytkownicy",
    loading: "Wczytywanie użytkownika…",
    descriptionSaved: "Zapisano opis.",
    linkIssued: "Wydano link. Wcześniejszy nieużyty link przestał działać.",
    passkeyRemoved: (name) => `Usunięto klucz „${name}”.`,
    granted: (username, role) => `Użytkownik ${username} ma teraz rolę ${role}.`,
    revoked: (username, role) => `Użytkownik ${username} nie ma już roli ${role}.`,
    sessionsEnded: (username) => `Zakończono sesje użytkownika ${username}.`,
    disabled: (username) => `Wyłączono użytkownika ${username}.`,
    enabled: (username) => `Włączono ponownie użytkownika ${username}.`,
    confirmDelete: (username) =>
      `Usunąć użytkownika ${username} razem z\u00a0kluczami dostępu, sesjami, linkiem i\u00a0rolami? Tego nie można cofnąć.`,
    status: "Stan",
    subject: "Identyfikator (sub)",
    description: "Opis",
    saveDescription: "Zapisz opis",
    linkHeading: "Link do rejestracji",
    enrollHelp: "Link rejestracyjny pozwala zarejestrować pierwszy klucz dostępu. Jest ważny 24 godziny.",
    reenrollHelp:
      "Link do ponownej rejestracji służy do odzyskania dostępu, gdy klucze dostępu zaginęły. Jest ważny 1 godzinę; jego użycie usuwa wszystkie klucze dostępu i\u00a0sesje tego konta.",
    issuingRevokes: "Wydanie linku unieważnia wcześniejszy nieużyty link.",
    issueEnroll: "Wydaj link rejestracyjny",
    issueReenroll: "Wydaj link do ponownej rejestracji",
    passkeys: "Klucze dostępu",
    onlyPasskey: (username) =>
      `To jedyny klucz dostępu użytkownika ${username}, więc nie można go usunąć. Jeśli klucz zaginął, wydaj link do ponownej rejestracji; jeśli mógł zostać skradziony, najpierw wyłącz konto.`,
    noPasskeys: "Brak kluczy dostępu.",
    added: (time) => <>Dodano {time}</>,
    removePasskey: (name) => (
      <>
        Usuń<span className="visually-hidden"> klucz „{name}”</span>
      </>
    ),
    removeTitle: (name, username) => `Usunąć klucz „${name}” użytkownika ${username}?`,
    removeConfirm: "Usuń klucz dostępu",
    removeNoSignIn: (username) => `Nie będzie można się nim już zalogować na konto ${username}.`,
    removeSignsOut: (username) =>
      `Wszystkie inne przeglądarki zalogowane na konto ${username}, również na urządzeniu z\u00a0tym kluczem, zostaną wylogowane; aplikacje zauważą to w\u00a0ciągu 10 minut.`,
    removeLast: (username) =>
      `To jedyny klucz dostępu tego konta: po ponownym włączeniu konto ${username} będzie miało stan „zaproszone” i\u00a0będzie potrzebny nowy link rejestracyjny.`,
    roles: "Role",
    rolesHelp: (builtIn) =>
      `Tokeny dla klienta zawierają role, które użytkownik ma w\u00a0tym kliencie – od następnego tokenu (w\u00a0ciągu 10 minut). Rola admin w\u00a0kliencie ${builtIn} od razu daje dostęp do stron administracji.`,
    noRoles: "Brak ról.",
    revoke: (role) => (
      <>
        Odbierz<span className="visually-hidden"> rolę {role}</span>
      </>
    ),
    rolesFailed: "Nie udało się wczytać ról do przypisania. Odśwież stronę, aby spróbować ponownie.",
    noOtherRoles: (link) => <>Brak innych ról do przypisania. Utwórz role na stronie klienta w&nbsp;sekcji {link}.</>,
    clientsAndRoles: "Klienci i\u00a0role",
    roleToGrant: "Rola do przypisania",
    chooseRole: "Wybierz rolę…",
    grant: "Przypisz rolę",
    access: "Dostęp",
    endSessions: "Zakończ wszystkie sesje",
    enable: "Włącz użytkownika ponownie",
    disable: "Wyłącz użytkownika",
    delete: "Usuń użytkownika",
    accessHelp:
      "Wyłączenie kończy sesje użytkownika i\u00a0unieważnia jego nieużyty link. Zakończenie sesji wylogowuje użytkownika ze wszystkich przeglądarek; aplikacje zauważą to w\u00a0ciągu 10 minut.",
  },
});

type UserResponse = { user: User; passkeys: Passkey[]; roles: Assignment[] };
type ClientsResponse = { clients: Client[] };

// A role option's value names both the client and the role. Both are
// [a-z0-9._-] (rbac.ValidClientID), so a space can't occur in either.
function roleValue(a: Assignment): string {
  return `${a.client_id} ${a.role}`;
}

function roleLabel(a: Assignment): string {
  return t.role(a.role, a.client_id);
}
type LinkResponse = { link: Link };

// UserPage remounts UserDetails for each user, so nothing of the previous
// user (data, an issued link, a late response) carries over when only the
// :sub parameter changes, e.g. through the history menu.
export function UserPage() {
  const sub = useParams().sub ?? "";
  return <UserDetails key={sub} sub={sub} />;
}

function UserDetails({ sub }: { sub: string }) {
  const api = apiUserPath(sub);
  const navigate = useNavigate();
  const [data, setData] = useState<UserResponse>();
  // undefined: the clients list couldn't be loaded; the rest of the page
  // still works.
  const [clients, setClients] = useState<Client[]>();
  const [grantChoice, setGrantChoice] = useState("");
  const [description, setDescription] = useState("");
  const [link, setLink] = useState<Link>();
  // The passkey whose removal the dialog is asking about, and its Remove
  // button.
  const [removing, setRemoving] = useState<{ key: Passkey; opener: HTMLElement }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  // load fetches the user, and the clients for the roles to grant. The
  // description field takes the stored value only on the first load and
  // after saving it, so other actions keep an unsaved edit.
  const load = useCallback(
    async (syncDescription: boolean) => {
      const [res, list] = await Promise.all([
        get<UserResponse>(api),
        get<ClientsResponse>(apiClientsPath).catch(() => undefined),
      ]);
      setData(res);
      setClients(list?.clients);
      if (syncDescription) {
        setDescription(res.user.description);
      }
    },
    [api],
  );

  useEffect(() => {
    load(true).catch((err: unknown) => setError(errorText(err)));
  }, [load]);

  // change runs one admin action, then reloads the user. A change to the
  // account hides the shown link: disabling revokes it, and the panel must
  // not outlive the state it was issued for. Role changes (keepLink) leave
  // links alone, so they keep it. succeeded runs as soon as the action
  // succeeds, so a field it clears keeps what is chosen during the reload.
  // done is announced with the buttons usable again: the page is ready
  // when it is said to be. The action's own error wins over a failed
  // reload. It reports whether the action succeeded.
  async function change(
    action: () => Promise<unknown>,
    done: string,
    { syncDescription = false, keepLink = false, succeeded = () => {} } = {},
  ): Promise<boolean> {
    setBusy(true);
    setError("");
    setStatus("");
    if (!keepLink) {
      setLink(undefined);
    }
    let failed = false;
    try {
      await action();
      succeeded();
    } catch (err) {
      failed = true;
      setError(errorText(err));
    }
    try {
      await load(syncDescription);
    } catch (err) {
      if (!failed) {
        setError(errorText(err));
      }
    }
    if (!failed) {
      setStatus(done);
    }
    setBusy(false);
    return !failed;
  }

  if (!data) {
    return (
      <Page title={t.title} error={error} wide>
        <p className="back">
          <RouterLink to={usersPath}>{t.allUsers}</RouterLink>
        </p>
        {!error && <p>{t.loading}</p>}
      </Page>
    );
  }

  const { user, passkeys, roles } = data;
  const name = user.username;
  // PRD §5.1: an active user always has a passkey.
  const onlyPasskey = user.status === "active" && passkeys.length === 1;
  const held = new Set(roles.map(roleValue));
  // Every role the user doesn't hold yet, grouped by client.
  const grantable = (clients ?? [])
    .map((c) => ({ client: c.client_id, roles: c.roles.filter((r) => !held.has(roleValue({ client_id: c.client_id, role: r }))) }))
    .filter((g) => g.roles.length > 0);

  function saveDescription(e: FormEvent) {
    e.preventDefault();
    change(() => put(`${api}/description`, { description }), t.descriptionSaved, { syncDescription: true });
  }

  async function issueLink() {
    setBusy(true);
    setError("");
    setStatus("");
    setLink(undefined);
    try {
      setLink((await post<LinkResponse>(`${api}/link`, {})).link);
      setStatus(t.linkIssued);
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  }

  // The Remove button goes away with the passkey (or, after a refusal, with
  // the reload), so focus moves to the section's heading (WCAG 2.4.3).
  async function removePasskey(k: Passkey) {
    setRemoving(undefined);
    await change(() => del(`${api}/passkeys/${k.id}`), t.passkeyRemoved(k.name));
    document.getElementById("passkeys-heading")?.focus();
  }

  function grantRole(e: FormEvent) {
    e.preventDefault();
    const [client, role] = grantChoice.split(" ");
    if (!client || !role) {
      return;
    }
    const a = { client_id: client, role };
    change(() => put(rolePath(a), {}), t.granted(name, roleLabel(a)), {
      keepLink: true,
      succeeded: () => setGrantChoice(""),
    });
  }

  // The Revoke button goes away with the role, so focus moves to the
  // section's heading instead of falling to the page (WCAG 2.4.3).
  async function revokeRole(a: Assignment) {
    if (await change(() => del(rolePath(a)), t.revoked(name, roleLabel(a)), { keepLink: true })) {
      document.getElementById("roles-heading")?.focus();
    }
  }

  function rolePath(a: Assignment): string {
    return `${api}/roles/${encodeURIComponent(a.client_id)}/${encodeURIComponent(a.role)}`;
  }

  function endSessions() {
    change(() => del(`${api}/sessions`), t.sessionsEnded(name));
  }

  function disable() {
    change(() => post(`${api}/disable`, {}), t.disabled(name));
  }

  function enable() {
    change(() => post(`${api}/enable`, {}), t.enabled(name));
  }

  async function remove() {
    if (!window.confirm(t.confirmDelete(name))) {
      return;
    }
    setBusy(true);
    setError("");
    setStatus("");
    try {
      await del(api);
      navigate(usersPath, { state: { deleted: name } });
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  }

  return (
    <Page title={name} error={error} wide>
      <p className="back">
        <RouterLink to={usersPath}>{t.allUsers}</RouterLink>
      </p>
      <dl className="facts">
        <dt>{t.status}</dt>
        <dd>{statusLabel[user.status]}</dd>
        <dt>{t.subject}</dt>
        <dd className="mono">{user.sub}</dd>
      </dl>
      <p className="status" role="status">
        {status}
      </p>

      <form onSubmit={saveDescription}>
        <label htmlFor="description">{t.description}</label>
        <textarea id="description" value={description} onChange={(e) => setDescription(e.target.value)} rows={2} />
        <div className="actions">
          <BusyButton type="submit" className="secondary" busy={busy}>
            {t.saveDescription}
          </BusyButton>
        </div>
      </form>

      <section aria-labelledby="link-heading">
        <h2 id="link-heading">{t.linkHeading}</h2>
        {user.status === "disabled" ? (
          <p className="muted">{codeText("link_disabled")}</p>
        ) : (
          <>
            <p className="muted">
              {user.status === "invited" ? t.enrollHelp : t.reenrollHelp} {t.issuingRevokes}
            </p>
            <div className="actions">
              <BusyButton type="button" className="secondary" onClick={issueLink} busy={busy}>
                {user.status === "invited" ? t.issueEnroll : t.issueReenroll}
              </BusyButton>
            </div>
          </>
        )}
        {link && <LinkPanel username={name} link={link} />}
      </section>

      <section aria-labelledby="passkeys-heading">
        <h2 id="passkeys-heading" tabIndex={-1}>
          {t.passkeys}
        </h2>
        {onlyPasskey && <p className="muted">{t.onlyPasskey(name)}</p>}
        {passkeys.length === 0 ? (
          <p className="muted">{t.noPasskeys}</p>
        ) : (
          <ul className="passkeys">
            {passkeys.map((k) => {
              const added = new Date(k.created_at * 1000);
              return (
                <li key={k.id}>
                  <p className="passkey-name">{k.name}</p>
                  <p className="muted">
                    {t.added(<time dateTime={added.toISOString()}>{date.format(added)}</time>)}
                  </p>
                  {!onlyPasskey && (
                    <div className="actions">
                      <BusyButton
                        type="button"
                        className="secondary"
                        onClick={(e) => setRemoving({ key: k, opener: e.currentTarget })}
                        busy={busy}
                      >
                        {t.removePasskey(k.name)}
                      </BusyButton>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        {removing && (
          <ConfirmDialog
            title={t.removeTitle(removing.key.name, name)}
            confirm={t.removeConfirm}
            opener={removing.opener}
            onConfirm={() => removePasskey(removing.key)}
            onCancel={() => setRemoving(undefined)}
          >
            <p>{t.removeNoSignIn(name)}</p>
            {user.status === "active" ? (
              <p>{t.removeSignsOut(name)}</p>
            ) : (
              passkeys.length === 1 && <p>{t.removeLast(name)}</p>
            )}
          </ConfirmDialog>
        )}
      </section>

      <section aria-labelledby="roles-heading">
        <h2 id="roles-heading" tabIndex={-1}>
          {t.roles}
        </h2>
        <p className="muted">{t.rolesHelp(builtInClient)}</p>
        {roles.length === 0 ? (
          <p className="muted">{t.noRoles}</p>
        ) : (
          <ul className="passkeys roles">
            {roles.map((a) => (
              <li key={roleValue(a)}>
                <p className="passkey-name">
                  {t.roleItem(
                    <span className="mono">{a.role}</span>,
                    <RouterLink to={clientPath(a.client_id)} className="mono">
                      {a.client_id}
                    </RouterLink>,
                  )}
                </p>
                <div className="actions">
                  <BusyButton type="button" className="secondary" onClick={() => revokeRole(a)} busy={busy}>
                    {t.revoke(roleLabel(a))}
                  </BusyButton>
                </div>
              </li>
            ))}
          </ul>
        )}
        {clients === undefined ? (
          <p className="muted">{t.rolesFailed}</p>
        ) : grantable.length === 0 ? (
          <p className="muted">{t.noOtherRoles(<RouterLink to="/admin/clients">{t.clientsAndRoles}</RouterLink>)}</p>
        ) : (
          <form onSubmit={grantRole}>
            <label htmlFor="grant-role">{t.roleToGrant}</label>
            <div className="row">
              <select id="grant-role" value={grantChoice} onChange={(e) => setGrantChoice(e.target.value)} required>
                <option value="">{t.chooseRole}</option>
                {grantable.map((g) => (
                  <optgroup key={g.client} label={g.client}>
                    {g.roles.map((r) => {
                      const a = { client_id: g.client, role: r };
                      return (
                        <option key={r} value={roleValue(a)}>
                          {roleLabel(a)}
                        </option>
                      );
                    })}
                  </optgroup>
                ))}
              </select>
              <BusyButton type="submit" className="secondary" busy={busy}>
                {t.grant}
              </BusyButton>
            </div>
          </form>
        )}
      </section>

      <section aria-labelledby="access-heading">
        <h2 id="access-heading">{t.access}</h2>
        <div className="actions">
          {user.status === "active" && (
            <BusyButton type="button" className="secondary" onClick={endSessions} busy={busy}>
              {t.endSessions}
            </BusyButton>
          )}
          {user.status === "disabled" ? (
            <BusyButton type="button" className="secondary" onClick={enable} busy={busy}>
              {t.enable}
            </BusyButton>
          ) : (
            <BusyButton type="button" className="secondary" onClick={disable} busy={busy}>
              {t.disable}
            </BusyButton>
          )}
          <BusyButton type="button" className="secondary danger" onClick={remove} busy={busy}>
            {t.delete}
          </BusyButton>
        </div>
        <p className="muted">{t.accessHelp}</p>
      </section>
    </Page>
  );
}
