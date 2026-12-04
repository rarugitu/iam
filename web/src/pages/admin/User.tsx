// Admin: one user (PRD §5.1, §5.2, §5.3, §5.7). Edit the description,
// disable or re-enable, issue an enrollment or re-enroll link (copyable,
// with QR), remove single passkeys, end all sessions, delete. Which actions
// show depends on the status (§5.1 lifecycle); the server enforces every
// rule, including the last-admin one, and its message is shown. The page
// reloads the user after each change, so it shows what the server stored.
// Loaded lazily (App.tsx).
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link as RouterLink, useNavigate, useParams } from "react-router";
import { del, get, post, put } from "../../api";
import { Page } from "../Page";
import { apiUserPath, date, errorText, statusLabel, usersPath, type Link, type Passkey, type User } from "./admin";
import { LinkPanel } from "./LinkPanel";

type UserResponse = { user: User; passkeys: Passkey[] };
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
  const [description, setDescription] = useState("");
  const [link, setLink] = useState<Link>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  // load fetches the user. The description field takes the stored value
  // only on the first load and after saving it, so other actions keep an
  // unsaved edit.
  const load = useCallback(
    async (syncDescription: boolean) => {
      const res = await get<UserResponse>(api);
      setData(res);
      if (syncDescription) {
        setDescription(res.user.description);
      }
    },
    [api],
  );

  useEffect(() => {
    load(true).catch((err: unknown) => setError(errorText(err)));
  }, [load]);

  // change runs one admin action, then reloads the user. Any change other
  // than issuing a link hides the shown link: disabling revokes it, and
  // the panel must not outlive the state it was issued for.
  // The action's own error wins over a failed reload.
  async function change(action: () => Promise<unknown>, done: string, syncDescription = false) {
    setBusy(true);
    setError("");
    setStatus("");
    setLink(undefined);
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

  const { user, passkeys } = data;
  const name = user.username;

  function saveDescription(e: FormEvent) {
    e.preventDefault();
    change(() => put(`${api}/description`, { description }), "Description saved.", true);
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

  function removePasskey(k: Passkey) {
    if (window.confirm(`Remove the passkey "${k.name}" of ${name}? It can no longer be used to sign in.`)) {
      change(() => del(`${api}/passkeys/${k.id}`), `${k.name} removed.`);
    }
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
          <button type="submit" className="secondary" disabled={busy}>
            Save description
          </button>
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
              <button type="button" className="secondary" onClick={issueLink} disabled={busy}>
                {user.status === "invited" ? "Issue enrollment link" : "Issue re-enroll link"}
              </button>
            </div>
          </>
        )}
        {link && <LinkPanel username={name} link={link} />}
      </section>

      <section aria-labelledby="passkeys-heading">
        <h2 id="passkeys-heading">Passkeys</h2>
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
                  <div className="actions">
                    <button type="button" className="secondary" onClick={() => removePasskey(k)} disabled={busy}>
                      Remove<span className="visually-hidden"> passkey {k.name}</span>
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section aria-labelledby="access-heading">
        <h2 id="access-heading">Access</h2>
        <div className="actions">
          {user.status === "active" && (
            <button type="button" className="secondary" onClick={endSessions} disabled={busy}>
              End all sessions
            </button>
          )}
          {user.status === "disabled" ? (
            <button type="button" className="secondary" onClick={enable} disabled={busy}>
              Re-enable user
            </button>
          ) : (
            <button type="button" className="secondary" onClick={disable} disabled={busy}>
              Disable user
            </button>
          )}
          <button type="button" className="secondary danger" onClick={remove} disabled={busy}>
            Delete user
          </button>
        </div>
        <p className="muted">
          Disabling ends the user's sessions and revokes their unused link. Ending sessions signs them out everywhere;
          apps notice within 10 minutes.
        </p>
      </section>
    </Page>
  );
}
