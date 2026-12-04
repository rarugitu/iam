// Admin: one user (PRD §5.1, §5.2, §5.3, §5.6, §5.7). Edit the description,
// disable or re-enable, issue an enrollment or re-enroll link (copyable,
// with QR), remove single passkeys (not an active user's only one: §5.1
// has no active user without a passkey, so the page points to a re-enroll
// link), end all sessions, grant and revoke roles, delete. Which actions
// show depends on the status (§5.1 lifecycle); the server enforces every
// rule, including the last-admin one, and its message is shown. The page
// reloads the user after each change, so it shows what the server stored.
// Loaded lazily (App.tsx).
import { useCallback, useEffect, useState, type FormEvent, type MouseEvent } from "react";
import { Link as RouterLink, useNavigate, useParams } from "react-router";
import { del, get, post, put } from "../../api";
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import {
  apiClientsPath,
  apiUserPath,
  builtInClient,
  clientPath,
  date,
  errorText,
  statusLabel,
  usersPath,
  type Assignment,
  type Client,
  type Link,
  type Passkey,
  type User,
} from "./admin";
import { closeDialog, ConfirmDialog } from "../ConfirmDialog";
import { LinkPanel } from "./LinkPanel";

type UserResponse = { user: User; passkeys: Passkey[]; roles: Assignment[] };
type ClientsResponse = { clients: Client[] };

// A role option's value names both the client and the role. Both are
// [a-z0-9._-] (rbac.ValidClientID), so a space can't occur in either.
function roleValue(a: Assignment): string {
  return `${a.client_id} ${a.role}`;
}

function roleLabel(a: Assignment): string {
  return `${a.role} on ${a.client_id}`;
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
  // links alone, so they keep it. The action's own error wins over a
  // failed reload. It reports whether the action succeeded.
  async function change(
    action: () => Promise<unknown>,
    done: string,
    { syncDescription = false, keepLink = false } = {},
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
      setStatus(done);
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
    setBusy(false);
    return !failed;
  }

  if (!data) {
    return (
      <Page title="User" error={error} wide>
        <p>
          <RouterLink to={usersPath}>All users</RouterLink>
        </p>
        {!error && <p>Loading the user…</p>}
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
    change(() => put(`${api}/description`, { description }), "Description saved.", { syncDescription: true });
  }

  async function issueLink() {
    setBusy(true);
    setError("");
    setStatus("");
    setLink(undefined);
    try {
      setLink((await post<LinkResponse>(`${api}/link`, {})).link);
      setStatus("Link issued. Any earlier unused link no longer works.");
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  }

  // The Remove button goes away with the passkey (or, after a refusal, with
  // the reload), so focus moves to the section's heading (WCAG 2.4.3).
  async function removePasskey(k: Passkey) {
    setRemoving(undefined);
    await change(() => del(`${api}/passkeys/${k.id}`), `${k.name} removed.`);
    document.getElementById("passkeys-heading")?.focus();
  }

  // The dialog's "Cancel and go to End all sessions" link: no removal,
  // focus on that button.
  function toEndSessions(e: MouseEvent<HTMLAnchorElement>) {
    e.preventDefault();
    closeDialog(e.currentTarget);
    document.getElementById("end-sessions")?.focus();
  }

  function grantRole(e: FormEvent) {
    e.preventDefault();
    const [client, role] = grantChoice.split(" ");
    if (!client || !role) {
      return;
    }
    const a = { client_id: client, role };
    change(() => put(rolePath(a), {}), `${name} now has ${roleLabel(a)}.`, { keepLink: true }).then(
      (ok) => ok && setGrantChoice(""),
    );
  }

  // The Revoke button goes away with the role, so focus moves to the
  // section's heading instead of falling to the page (WCAG 2.4.3).
  async function revokeRole(a: Assignment) {
    if (await change(() => del(rolePath(a)), `${name} no longer has ${roleLabel(a)}.`, { keepLink: true })) {
      document.getElementById("roles-heading")?.focus();
    }
  }

  function rolePath(a: Assignment): string {
    return `${api}/roles/${encodeURIComponent(a.client_id)}/${encodeURIComponent(a.role)}`;
  }

  function endSessions() {
    change(() => del(`${api}/sessions`), `${name}'s sessions ended.`);
  }

  function disable() {
    change(() => post(`${api}/disable`, {}), `${name} disabled.`);
  }

  function enable() {
    change(() => post(`${api}/enable`, {}), `${name} re-enabled.`);
  }

  async function remove() {
    if (!window.confirm(`Delete ${name} with their passkeys, sessions, link and roles? This can't be undone.`)) {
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
      <p>
        <RouterLink to={usersPath}>All users</RouterLink>
      </p>
      <dl className="facts">
        <dt>Status</dt>
        <dd>{statusLabel[user.status]}</dd>
        <dt>Subject (sub)</dt>
        <dd className="mono">{user.sub}</dd>
      </dl>
      <p className="status" role="status">
        {status}
      </p>

      <form onSubmit={saveDescription}>
        <label htmlFor="description">Description</label>
        <textarea id="description" value={description} onChange={(e) => setDescription(e.target.value)} rows={2} />
        <div className="actions">
          <BusyButton type="submit" className="secondary" busy={busy}>
            Save description
          </BusyButton>
        </div>
      </form>

      <section aria-labelledby="link-heading">
        <h2 id="link-heading">Sign-in link</h2>
        {user.status === "disabled" ? (
          <p className="muted">Disabled users can't get a link. Re-enable the user first.</p>
        ) : (
          <>
            <p className="muted">
              {user.status === "invited"
                ? "An enrollment link lets the user register their first passkey. It is valid for 24 hours."
                : "A re-enroll link is for a user who lost their passkeys. It is valid for 1 hour; using it deletes all of their passkeys and sessions."}{" "}
              Issuing a link revokes any earlier unused one.
            </p>
            <div className="actions">
              <BusyButton type="button" className="secondary" onClick={issueLink} busy={busy}>
                {user.status === "invited" ? "Issue enrollment link" : "Issue re-enroll link"}
              </BusyButton>
            </div>
          </>
        )}
        {link && <LinkPanel username={name} link={link} />}
      </section>

      <section aria-labelledby="passkeys-heading">
        <h2 id="passkeys-heading" tabIndex={-1}>
          Passkeys
        </h2>
        {onlyPasskey && (
          <p className="muted">
            This is {name}'s only passkey, so it can't be removed. If they lost it, issue a re-enroll link instead; if
            it may be stolen, disable the user first.
          </p>
        )}
        {passkeys.length === 0 ? (
          <p className="muted">No passkeys.</p>
        ) : (
          <ul className="passkeys">
            {passkeys.map((k) => {
              const added = new Date(k.created_at * 1000);
              return (
                <li key={k.id}>
                  <p className="passkey-name">{k.name}</p>
                  <p className="muted">
                    Added <time dateTime={added.toISOString()}>{date.format(added)}</time>
                  </p>
                  {!onlyPasskey && (
                    <div className="actions">
                      <BusyButton
                        type="button"
                        className="secondary"
                        onClick={(e) => setRemoving({ key: k, opener: e.currentTarget })}
                        busy={busy}
                      >
                        Remove<span className="visually-hidden"> passkey {k.name}</span>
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
            title={`Remove the passkey "${removing.key.name}" of ${name}?`}
            confirm="Remove passkey"
            opener={removing.opener}
            onConfirm={() => removePasskey(removing.key)}
            onCancel={() => setRemoving(undefined)}
          >
            <p>{name} can no longer sign in with it.</p>
            {user.status === "active" ? (
              <p>
                Browsers already signed in, including on the device that holds it, stay signed in until their sessions
                end, which can take up to 7 days. Ending all of {name}'s sessions signs them out; apps notice within 10
                minutes.{" "}
                <a href="#end-sessions" onClick={toEndSessions}>
                  Cancel and go to End all sessions
                </a>
              </p>
            ) : (
              passkeys.length === 1 && (
                <p>It is their only passkey: re-enabling {name} then makes them invited, with a new enrollment link.</p>
              )
            )}
          </ConfirmDialog>
        )}
      </section>

      <section aria-labelledby="roles-heading">
        <h2 id="roles-heading" tabIndex={-1}>
          Roles
        </h2>
        <p className="muted">
          Tokens for a client carry the roles the user holds on that client, from the next token (within 10 minutes).
          Admin on {builtInClient} gives access to this administration at once.
        </p>
        {roles.length === 0 ? (
          <p className="muted">No roles.</p>
        ) : (
          <ul className="passkeys roles">
            {roles.map((a) => (
              <li key={roleValue(a)}>
                <p className="passkey-name">
                  <span className="mono">{a.role}</span> on{" "}
                  <RouterLink to={clientPath(a.client_id)} className="mono">
                    {a.client_id}
                  </RouterLink>
                </p>
                <div className="actions">
                  <BusyButton type="button" className="secondary" onClick={() => revokeRole(a)} busy={busy}>
                    Revoke<span className="visually-hidden"> {roleLabel(a)}</span>
                  </BusyButton>
                </div>
              </li>
            ))}
          </ul>
        )}
        {clients === undefined ? (
          <p className="muted">The roles to grant couldn't be loaded. Reload the page to try again.</p>
        ) : grantable.length === 0 ? (
          <p className="muted">
            No other roles to grant. Create roles on a client's page under{" "}
            <RouterLink to="/admin/clients">Clients and roles</RouterLink>.
          </p>
        ) : (
          <form onSubmit={grantRole}>
            <label htmlFor="grant-role">Role to grant</label>
            <div className="row">
              <select id="grant-role" value={grantChoice} onChange={(e) => setGrantChoice(e.target.value)} required>
                <option value="">Choose a role…</option>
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
                Grant role
              </BusyButton>
            </div>
          </form>
        )}
      </section>

      <section aria-labelledby="access-heading">
        <h2 id="access-heading">Access</h2>
        <div className="actions">
          {user.status === "active" && (
            <BusyButton type="button" id="end-sessions" className="secondary" onClick={endSessions} busy={busy}>
              End all sessions
            </BusyButton>
          )}
          {user.status === "disabled" ? (
            <BusyButton type="button" className="secondary" onClick={enable} busy={busy}>
              Re-enable user
            </BusyButton>
          ) : (
            <BusyButton type="button" className="secondary" onClick={disable} busy={busy}>
              Disable user
            </BusyButton>
          )}
          <BusyButton type="button" className="secondary danger" onClick={remove} busy={busy}>
            Delete user
          </BusyButton>
        </div>
        <p className="muted">
          Disabling ends the user's sessions and revokes their unused link. Ending sessions signs them out everywhere;
          apps notice within 10 minutes.
        </p>
      </section>
    </Page>
  );
}
