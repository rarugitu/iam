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
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import { apiClientPath, apiClientsPath, builtInClient, clientsPath, errorText, type Client } from "./admin";

type ListResponse = { clients: Client[] };

// The API's two URI lists (rbac.KindLogin and rbac.KindPostLogout).
type UriKind = "redirect_uris" | "post_logout_redirect_uris";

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
      <Page title={client === null ? "Client not found" : "Client"} error={error} wide>
        <p className="back">
          <RouterLink to={clientsPath}>All clients</RouterLink>
        </p>
        {client === null ? (
          <p>There is no client {id}. It may have been deleted.</p>
        ) : (
          !error && <p>Loading the client…</p>
        )}
      </Page>
    );
  }

  const builtIn = client.client_id === builtInClient;

  async function addURI(kind: UriKind, uri: string, added: () => void) {
    await change(() => post(`${api}/${kind}`, { uri }), `${uri} added.`, added);
  }

  // After a removal the pressed button is gone, so focus moves to its
  // section's heading instead of falling to the page (WCAG 2.4.3).
  async function removeURI(kind: UriKind, uri: string) {
    if (await change(() => del(`${api}/${kind}?${new URLSearchParams({ uri })}`), `${uri} removed.`)) {
      document.getElementById(`${kind}-heading`)?.focus();
    }
  }

  async function createRole(e: FormEvent) {
    e.preventDefault();
    const name = newRole;
    await change(() => post(`${api}/roles`, { name }), `Role ${name} created.`, () => setNewRole(""));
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
    if (await change(() => put(`${api}/roles/${encodeURIComponent(role)}`, { name }), `Role ${role} renamed to ${name}.`)) {
      closeRename(name);
    }
  }

  async function deleteRole(role: string) {
    if (
      window.confirm(
        `Delete the role ${role} of ${id}? Everyone who holds it loses it; apps see that in their next token (within 10 minutes).`,
      )
    ) {
      if (await change(() => del(`${api}/roles/${encodeURIComponent(role)}`), `Role ${role} deleted.`)) {
        document.getElementById("roles-heading")?.focus();
      }
    }
  }

  async function remove() {
    if (
      !window.confirm(
        `Delete the client ${id} with its redirect URIs, roles and their assignments? Its app can no longer sign users in. This can't be undone.`,
      )
    ) {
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
        <RouterLink to={clientsPath}>All clients</RouterLink>
      </p>
      {builtIn && (
        <p className="muted">
          Built-in client. It is only the namespace of iam's own admin role: apps can't use it to sign users in, and it
          and its admin role can't be changed or deleted. Grant or revoke admin on a user's page.
        </p>
      )}
      <p className="status" role="status">
        {status}
      </p>

      {!builtIn && (
        <>
          <UriList
            kind="redirect_uris"
            title="Redirect URIs"
            hint="Where iam sends users back after sign-in. Exact match: https, or http on 127.0.0.1, [::1] or localhost (any port) for native apps and local development, which always ask for a passkey: keep those on a separate dev client. https on localhost, 127.0.0.1 or [::1] is exact match with silent sign-in: dev clients only. No wildcards."
            label="New redirect URI"
            uris={client.redirect_uris}
            busy={busy}
            onAdd={addURI}
            onRemove={removeURI}
          />
          <UriList
            kind="post_logout_redirect_uris"
            title="Post-logout redirect URIs"
            hint="Where iam may send users after signing out from the app. Exact match, port included (no any-port rule for loopback hosts): https, or http on 127.0.0.1, [::1] or localhost. No wildcards."
            label="New post-logout redirect URI"
            uris={client.post_logout_redirect_uris}
            busy={busy}
            onAdd={addURI}
            onRemove={removeURI}
          />
        </>
      )}

      <section aria-labelledby="roles-heading">
        <h2 id="roles-heading" tabIndex={-1}>
          Roles
        </h2>
        <p className="muted">
          Flat roles the app maps to its own rules. Tokens for this client carry the roles the user holds on it.
          Assign roles on a user's page; changes apply from the next token (within 10 minutes).
        </p>
        {client.roles.length === 0 ? (
          <p className="muted">No roles.</p>
        ) : (
          <ul className="passkeys roles">
            {client.roles.map((role) => (
              <li key={role}>
                {editing === role ? (
                  <form onSubmit={(e) => renameRole(e, role)}>
                    <label htmlFor="role-name">New name for role {role}</label>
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
                        Save
                      </BusyButton>
                      <button type="button" className="secondary" onClick={() => closeRename(role)}>
                        Cancel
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
                          Rename<span className="visually-hidden"> role {role}</span>
                        </BusyButton>
                        <BusyButton type="button" className="secondary danger" onClick={() => deleteRole(role)} busy={busy}>
                          Delete<span className="visually-hidden"> role {role}</span>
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
            <label htmlFor="new-role">New role name</label>
            <p className="muted" id="role-rule">
              1–64 characters: lowercase letters, digits, dot, underscore and hyphen.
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
                Create role
              </BusyButton>
            </div>
          </form>
        )}
      </section>

      {!builtIn && (
        <section aria-labelledby="delete-heading">
          <h2 id="delete-heading">Delete</h2>
          <p className="muted">
            Deleting the client removes its redirect URIs, its roles and everyone's assignments of them.
          </p>
          <div className="actions">
            <BusyButton type="button" className="secondary danger" onClick={remove} busy={busy}>
              Delete client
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
  uris: string[];
  busy: boolean;
  onAdd: (kind: UriKind, uri: string, added: () => void) => Promise<void>;
  onRemove: (kind: UriKind, uri: string) => Promise<void>;
};

// UriList is one of the client's two URI lists with its add form. A URI
// is stored exactly as typed, since matching compares strings exactly
// (PRD §5.4); the server checks it.
function UriList({ kind, title, hint, label, uris, busy, onAdd, onRemove }: UriListProps) {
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
        <p className="muted">None.</p>
      ) : (
        <ul className="passkeys uris" aria-labelledby={`${kind}-heading`}>
          {uris.map((u) => (
            <li key={u}>
              <p className="mono">{u}</p>
              <div className="actions">
                <BusyButton type="button" className="secondary" onClick={() => onRemove(kind, u)} busy={busy}>
                  Remove<span className="visually-hidden"> {u}</span>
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
            Add<span className="visually-hidden"> {label.replace(/^New /, "")}</span>
          </BusyButton>
        </div>
      </form>
    </section>
  );
}
