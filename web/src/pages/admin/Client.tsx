// Admin: one client (PRD §5.1, §5.3, §5.4, §5.6, §5.7). Register and
// remove its redirect URIs and post-logout redirect URIs (exact strings,
// https or loopback http), create, rename and delete its roles, and delete
// the client. The built-in client iam is shown read-only: it is only the
// namespace of iam's admin role. The server enforces every rule and its
// message is shown; the page reloads the client after each change, so it
// shows what the server stored. Loaded lazily (App.tsx).
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link as RouterLink, useNavigate, useParams } from "react-router";
import { del, get, post, put } from "../../api";
import { messages } from "../../i18n";
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import { apiClientPath, apiClientsPath, builtInClient, clientsPath, errorText, type Client } from "./admin";

type ListResponse = { clients: Client[] };

// The API's two URI lists (rbac.KindLogin and rbac.KindPostLogout).
type UriKind = "redirect_uris" | "post_logout_redirect_uris";

const t = messages({
  en: {
    notFound: "Client not found",
    title: "Client",
    allClients: "All clients",
    noClient: (client: string) => `There is no client ${client}. It may have been deleted.`,
    loading: "Loading the client…",
    uriAdded: (uri: string) => `${uri} added.`,
    uriRemoved: (uri: string) => `${uri} removed.`,
    roleCreated: (role: string) => `Role ${role} created.`,
    roleRenamed: (role: string, name: string) => `Role ${role} renamed to ${name}.`,
    confirmDeleteRole: (role: string, client: string) =>
      `Delete the role ${role} of ${client}? Everyone who holds it loses it; apps see that in their next token (within 10 minutes).`,
    roleDeleted: (role: string) => `Role ${role} deleted.`,
    confirmDelete: (client: string) =>
      `Delete the client ${client} with its redirect URIs, roles and their assignments? Its app can no longer sign users in. This can't be undone.`,
    builtIn:
      "Built-in client. It is only the namespace of iam's own admin role: apps can't use it to sign users in, and it and its admin role can't be changed or deleted. Grant or revoke admin on a user's page.",
    redirectTitle: "Redirect URIs",
    redirectHint:
      "Where iam sends users back after sign-in. Exact match: https, or http on 127.0.0.1, [::1] or localhost (any port) for native apps and local development, which always ask for a passkey: keep those on a separate dev client. https on localhost, 127.0.0.1 or [::1] is exact match with silent sign-in: dev clients only. No wildcards.",
    redirectLabel: "New redirect URI",
    redirectAdd: "redirect URI",
    logoutTitle: "Post-logout redirect URIs",
    logoutHint:
      "Where iam may send users after signing out from the app. Exact match, port included (no any-port rule for loopback hosts): https, or http on 127.0.0.1, [::1] or localhost. No wildcards.",
    logoutLabel: "New post-logout redirect URI",
    logoutAdd: "post-logout redirect URI",
    roles: "Roles",
    rolesHelp:
      "Flat roles the app maps to its own rules. Tokens for this client carry the roles the user holds on it. Assign roles on a user's page; changes apply from the next token (within 10 minutes).",
    noRoles: "No roles.",
    newNameFor: (role: string) => `New name for role ${role}`,
    save: "Save",
    cancel: "Cancel",
    rename: (role: string) => (
      <>
        Rename<span className="visually-hidden"> role {role}</span>
      </>
    ),
    deleteRole: (role: string) => (
      <>
        Delete<span className="visually-hidden"> role {role}</span>
      </>
    ),
    newRole: "New role name",
    roleRule: "1–64 characters: lowercase letters, digits, dot, underscore and hyphen.",
    createRole: "Create role",
    deleteHeading: "Delete",
    deleteHelp: "Deleting the client removes its redirect URIs, its roles and everyone's assignments of them.",
    deleteClient: "Delete client",
    none: "None.",
    remove: (uri: string) => (
      <>
        Remove<span className="visually-hidden"> {uri}</span>
      </>
    ),
    add: (what: string) => (
      <>
        Add<span className="visually-hidden"> {what}</span>
      </>
    ),
  },
  pl: {
    notFound: "Nie znaleziono klienta",
    title: "Klient",
    allClients: "Wszyscy klienci",
    noClient: (client) => `Nie ma klienta ${client}. Mógł zostać usunięty.`,
    loading: "Wczytywanie klienta…",
    uriAdded: (uri) => `Dodano adres ${uri}.`,
    uriRemoved: (uri) => `Usunięto adres ${uri}.`,
    roleCreated: (role) => `Utworzono rolę ${role}.`,
    roleRenamed: (role, name) => `Zmieniono nazwę roli ${role} na ${name}.`,
    confirmDeleteRole: (role, client) =>
      `Usunąć rolę ${role} klienta ${client}? Rola zostanie odebrana wszystkim użytkownikom, którzy ją mają; aplikacje zobaczą to w\u00a0następnym tokenie (w\u00a0ciągu 10 minut).`,
    roleDeleted: (role) => `Usunięto rolę ${role}.`,
    confirmDelete: (client) =>
      `Usunąć klienta ${client} razem z\u00a0adresami przekierowania, rolami i\u00a0ich przypisaniami? Jego aplikacja nie będzie mogła już logować użytkowników. Tego nie można cofnąć.`,
    builtIn:
      "Klient wbudowany. Służy tylko jako przestrzeń nazw dla roli admin samego iam: aplikacje nie mogą przez niego logować użytkowników, a\u00a0klienta ani jego roli admin nie można zmienić ani usunąć. Rolę admin przypisuje się i\u00a0odbiera na stronie użytkownika.",
    redirectTitle: "Adresy przekierowania",
    redirectHint:
      "Adresy, pod które iam odsyła użytkowników po zalogowaniu. Dokładne dopasowanie: https albo http na 127.0.0.1, [::1] lub localhost (dowolny port) dla aplikacji natywnych i\u00a0programowania lokalnego, które zawsze wymagają klucza dostępu: trzymaj je w\u00a0osobnym kliencie deweloperskim. https na localhost, 127.0.0.1 lub [::1] to dokładne dopasowanie z\u00a0cichym logowaniem: tylko dla klientów deweloperskich. Bez symboli wieloznacznych.",
    redirectLabel: "Nowy adres przekierowania",
    redirectAdd: "adres przekierowania",
    logoutTitle: "Adresy przekierowania po wylogowaniu",
    logoutHint:
      "Adresy, pod które iam może odesłać użytkowników po wylogowaniu z\u00a0aplikacji. Dokładne dopasowanie, łącznie z\u00a0portem (bez reguły dowolnego portu dla hostów loopback): https albo http na 127.0.0.1, [::1] lub localhost. Bez symboli wieloznacznych.",
    logoutLabel: "Nowy adres przekierowania po wylogowaniu",
    logoutAdd: "adres przekierowania po wylogowaniu",
    roles: "Role",
    rolesHelp:
      "Płaskie role, które aplikacja mapuje na własne reguły. Tokeny dla tego klienta zawierają role, które użytkownik ma w\u00a0tym kliencie. Role przypisuje się na stronie użytkownika; zmiany obowiązują od następnego tokenu (w\u00a0ciągu 10 minut).",
    noRoles: "Brak ról.",
    newNameFor: (role) => `Nowa nazwa roli ${role}`,
    save: "Zapisz",
    cancel: "Anuluj",
    rename: (role) => (
      <>
        Zmień nazwę<span className="visually-hidden"> roli {role}</span>
      </>
    ),
    deleteRole: (role) => (
      <>
        Usuń<span className="visually-hidden"> rolę {role}</span>
      </>
    ),
    newRole: "Nazwa nowej roli",
    roleRule: "Od 1 do 64 znaków: małe litery, cyfry, kropka, podkreślnik i\u00a0łącznik.",
    createRole: "Utwórz rolę",
    deleteHeading: "Usuwanie",
    deleteHelp: "Usunięcie klienta usuwa jego adresy przekierowania, role i\u00a0wszystkie przypisania tych ról.",
    deleteClient: "Usuń klienta",
    none: "Brak.",
    remove: (uri) => (
      <>
        Usuń<span className="visually-hidden"> {uri}</span>
      </>
    ),
    add: (what) => (
      <>
        Dodaj<span className="visually-hidden"> {what}</span>
      </>
    ),
  },
});

// ClientPage remounts ClientDetails for each client, so nothing of the
// previous client carries over when only the :client parameter changes.
export function ClientPage() {
  const id = useParams().client ?? "";
  return <ClientDetails key={id} id={id} />;
}

function ClientDetails({ id }: { id: string }) {
  const api = apiClientPath(id);
  const navigate = useNavigate();
  const [client, setClient] = useState<Client | null>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [newRole, setNewRole] = useState("");
  const [editing, setEditing] = useState<string>();
  const [draft, setDraft] = useState("");
  // The role whose Rename button gets focus back after its form closes.
  const returnFocus = useRef<string>(undefined);

  // The API lists clients only as a whole; one client per app keeps the
  // list short (PRD §5.6). null means there is no such client.
  const load = useCallback(async () => {
    const { clients } = await get<ListResponse>(apiClientsPath);
    setClient(clients.find((c) => c.client_id === id) ?? null);
  }, [id]);

  useEffect(() => {
    load().catch((err: unknown) => setError(errorText(err)));
  }, [load]);

  // change runs one admin action, then reloads the client. It reports
  // whether the action succeeded. succeeded runs as soon as the action
  // succeeds, so a field it clears keeps what is typed during the reload.
  // done is announced with the buttons usable again: the page is ready
  // when it is said to be. The action's own error wins over a failed
  // reload.
  async function change(action: () => Promise<unknown>, done: string, succeeded?: () => void): Promise<boolean> {
    setBusy(true);
    setError("");
    setStatus("");
    let ok = true;
    try {
      await action();
      succeeded?.();
    } catch (err) {
      ok = false;
      setError(errorText(err));
    }
    try {
      await load();
    } catch (err) {
      if (ok) {
        setError(errorText(err));
      }
    }
    if (ok) {
      setStatus(done);
    }
    setBusy(false);
    return ok;
  }

  if (client === undefined || client === null) {
    return (
      <Page title={client === null ? t.notFound : t.title} error={error} wide>
        <p className="back">
          <RouterLink to={clientsPath}>{t.allClients}</RouterLink>
        </p>
        {client === null ? <p>{t.noClient(id)}</p> : !error && <p>{t.loading}</p>}
      </Page>
    );
  }

  const builtIn = client.client_id === builtInClient;

  async function addURI(kind: UriKind, uri: string, added: () => void) {
    await change(() => post(`${api}/${kind}`, { uri }), t.uriAdded(uri), added);
  }

  // After a removal the pressed button is gone, so focus moves to its
  // section's heading instead of falling to the page (WCAG 2.4.3).
  async function removeURI(kind: UriKind, uri: string) {
    if (await change(() => del(`${api}/${kind}?${new URLSearchParams({ uri })}`), t.uriRemoved(uri))) {
      document.getElementById(`${kind}-heading`)?.focus();
    }
  }

  async function createRole(e: FormEvent) {
    e.preventDefault();
    const name = newRole;
    await change(() => post(`${api}/roles`, { name }), t.roleCreated(name), () => setNewRole(""));
  }

  function startRename(role: string) {
    setEditing(role);
    setDraft(role);
    setError("");
    setStatus("");
  }

  function closeRename(role: string) {
    returnFocus.current = role;
    setEditing(undefined);
  }

  async function renameRole(e: FormEvent, role: string) {
    e.preventDefault();
    const name = draft;
    if (await change(() => put(`${api}/roles/${encodeURIComponent(role)}`, { name }), t.roleRenamed(role, name))) {
      closeRename(name);
    }
  }

  async function deleteRole(role: string) {
    if (window.confirm(t.confirmDeleteRole(role, id))) {
      if (await change(() => del(`${api}/roles/${encodeURIComponent(role)}`), t.roleDeleted(role))) {
        document.getElementById("roles-heading")?.focus();
      }
    }
  }

  async function remove() {
    if (!window.confirm(t.confirmDelete(id))) {
      return;
    }
    setBusy(true);
    setError("");
    setStatus("");
    try {
      await del(api);
      navigate(clientsPath, { state: { deleted: id } });
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  }

  return (
    <Page title={client.client_id} error={error} wide>
      <p className="back">
        <RouterLink to={clientsPath}>{t.allClients}</RouterLink>
      </p>
      {builtIn && <p className="muted">{t.builtIn}</p>}
      <p className="status" role="status">
        {status}
      </p>

      {!builtIn && (
        <>
          <UriList
            kind="redirect_uris"
            title={t.redirectTitle}
            hint={t.redirectHint}
            label={t.redirectLabel}
            addLabel={t.redirectAdd}
            uris={client.redirect_uris}
            busy={busy}
            onAdd={addURI}
            onRemove={removeURI}
          />
          <UriList
            kind="post_logout_redirect_uris"
            title={t.logoutTitle}
            hint={t.logoutHint}
            label={t.logoutLabel}
            addLabel={t.logoutAdd}
            uris={client.post_logout_redirect_uris}
            busy={busy}
            onAdd={addURI}
            onRemove={removeURI}
          />
        </>
      )}

      <section aria-labelledby="roles-heading">
        <h2 id="roles-heading" tabIndex={-1}>
          {t.roles}
        </h2>
        <p className="muted">{t.rolesHelp}</p>
        {client.roles.length === 0 ? (
          <p className="muted">{t.noRoles}</p>
        ) : (
          <ul className="passkeys roles">
            {client.roles.map((role) => (
              <li key={role}>
                {editing === role ? (
                  <form onSubmit={(e) => renameRole(e, role)}>
                    <label htmlFor="role-name">{t.newNameFor(role)}</label>
                    <input
                      id="role-name"
                      value={draft}
                      onChange={(e) => setDraft(e.target.value)}
                      autoComplete="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      autoFocus
                    />
                    <div className="actions">
                      <BusyButton type="submit" busy={busy}>
                        {t.save}
                      </BusyButton>
                      <button type="button" className="secondary" onClick={() => closeRename(role)}>
                        {t.cancel}
                      </button>
                    </div>
                  </form>
                ) : (
                  <>
                    <p className="passkey-name mono">{role}</p>
                    {!builtIn && (
                      <div className="actions">
                        <BusyButton
                          type="button"
                          className="secondary"
                          onClick={() => startRename(role)}
                          busy={busy}
                          ref={(el) => {
                            // As in MyPasskeys: focus returns to it once
                            // its form closes.
                            if (el && returnFocus.current === role) {
                              returnFocus.current = undefined;
                              el.focus();
                            }
                          }}
                        >
                          {t.rename(role)}
                        </BusyButton>
                        <BusyButton type="button" className="secondary danger" onClick={() => deleteRole(role)} busy={busy}>
                          {t.deleteRole(role)}
                        </BusyButton>
                      </div>
                    )}
                  </>
                )}
              </li>
            ))}
          </ul>
        )}
        {!builtIn && (
          <form onSubmit={createRole}>
            <label htmlFor="new-role">{t.newRole}</label>
            <p className="muted" id="role-rule">
              {t.roleRule}
            </p>
            <div className="row">
              <input
                id="new-role"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value)}
                aria-describedby="role-rule"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                required
              />
              <BusyButton type="submit" className="secondary" busy={busy}>
                {t.createRole}
              </BusyButton>
            </div>
          </form>
        )}
      </section>

      {!builtIn && (
        <section aria-labelledby="delete-heading">
          <h2 id="delete-heading">{t.deleteHeading}</h2>
          <p className="muted">{t.deleteHelp}</p>
          <div className="actions">
            <BusyButton type="button" className="secondary danger" onClick={remove} busy={busy}>
              {t.deleteClient}
            </BusyButton>
          </div>
        </section>
      )}
    </Page>
  );
}

type UriListProps = {
  kind: UriKind;
  title: string;
  hint: string;
  label: string;
  // addLabel completes the Add button's accessible name.
  addLabel: string;
  uris: string[];
  busy: boolean;
  onAdd: (kind: UriKind, uri: string, added: () => void) => Promise<void>;
  onRemove: (kind: UriKind, uri: string) => Promise<void>;
};

// UriList is one of the client's two URI lists with its add form. A URI
// is stored exactly as typed, since matching compares strings exactly
// (PRD §5.4); the server checks it.
function UriList({ kind, title, hint, label, addLabel, uris, busy, onAdd, onRemove }: UriListProps) {
  const [uri, setURI] = useState("");

  async function add(e: FormEvent) {
    e.preventDefault();
    await onAdd(kind, uri, () => setURI(""));
  }

  return (
    <section aria-labelledby={`${kind}-heading`}>
      <h2 id={`${kind}-heading`} tabIndex={-1}>
        {title}
      </h2>
      <p className="muted" id={`${kind}-hint`}>
        {hint}
      </p>
      {uris.length === 0 ? (
        <p className="muted">{t.none}</p>
      ) : (
        <ul className="passkeys uris" aria-labelledby={`${kind}-heading`}>
          {uris.map((u) => (
            <li key={u}>
              <p className="mono">{u}</p>
              <div className="actions">
                <BusyButton type="button" className="secondary" onClick={() => onRemove(kind, u)} busy={busy}>
                  {t.remove(u)}
                </BusyButton>
              </div>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={add}>
        <label htmlFor={`new-${kind}`}>{label}</label>
        <div className="row">
          <input
            id={`new-${kind}`}
            type="text"
            inputMode="url"
            value={uri}
            onChange={(e) => setURI(e.target.value)}
            aria-describedby={`${kind}-hint`}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            required
          />
          <BusyButton type="submit" className="secondary" busy={busy}>
            {t.add(addLabel)}
          </BusyButton>
        </div>
      </form>
    </section>
  );
}
