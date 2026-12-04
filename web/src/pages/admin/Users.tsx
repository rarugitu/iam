// Admin: users (PRD §5.1, §5.7). Lists every user and creates new ones; a
// new user is invited, and their enrollment link (with QR) is shown right
// here. Each user links to their own page for the other actions. Loaded
// lazily (App.tsx), so the login route stays small (PRD §7).
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link as RouterLink, useLocation, useNavigate } from "react-router";
import { get, post } from "../../api";
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import { AdminNav } from "./AdminNav";
import { errorText, statusLabel, userPath, type Link, type User } from "./admin";
import { LinkPanel } from "./LinkPanel";

type ListResponse = { users: User[] };
type CreateResponse = { user: User; link: Link };

export function Users() {
  // A user page that deleted a user says so here, once: the message is
  // set after mount, so the live region announces it, and the history
  // entry's state is cleared, so a reload or Back doesn't repeat it.
  const location = useLocation();
  const navigate = useNavigate();
  const deleted = (location.state as { deleted?: string } | null)?.deleted;
  const [users, setUsers] = useState<User[]>();
  const [username, setUsername] = useState("");
  const [created, setCreated] = useState<CreateResponse>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => {
    if (deleted) {
      setStatus(`${deleted} deleted.`);
      navigate(location.pathname, { replace: true, state: null });
    }
  }, [deleted, navigate, location.pathname]);

  const load = useCallback(async () => {
    setUsers((await get<ListResponse>("/api/admin/users")).users);
  }, []);

  useEffect(() => {
    load().catch((err: unknown) => setError(errorText(err)));
  }, [load]);

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setStatus("");
    setCreated(undefined);
    // Announced with the form usable again, after the list reloads.
    let done = "";
    try {
      const res = await post<CreateResponse>("/api/admin/users", { username });
      setCreated(res);
      setUsername("");
      done = `${res.user.username} created.`;
      await load();
    } catch (err) {
      setError(errorText(err));
    }
    setStatus(done);
    setBusy(false);
  }

  return (
    <Page title="Users" error={error} wide>
      <AdminNav />
      <form onSubmit={create} className="inline-form">
        <label htmlFor="new-username">New user's username</label>
        <p className="muted" id="username-rule">
          1–64 characters: lowercase letters, digits, dot, underscore and hyphen. It can't be changed later.
        </p>
        <div className="row">
          <input
            id="new-username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            aria-describedby="username-rule"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            required
          />
          <BusyButton type="submit" busy={busy}>
            Create user
          </BusyButton>
        </div>
      </form>
      <p className="status" role="status">
        {status}
      </p>
      {created && <LinkPanel username={created.user.username} link={created.link} />}
      {users === undefined ? (
        !error && <p>Loading users…</p>
      ) : (
        // Explicit table roles and data-label: on phones the rows stack
        // as labelled blocks (NAV §5.6), and CSS display changes drop
        // table semantics in some browsers.
        <table className="list" role="table">
          <caption className="visually-hidden">Users</caption>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">
                Username
              </th>
              <th scope="col" role="columnheader">
                Status
              </th>
              <th scope="col" role="columnheader">
                Description
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {users.map((u) => (
              <tr key={u.sub} role="row">
                <td role="cell" data-label="Username">
                  <RouterLink to={userPath(u.sub)}>{u.username}</RouterLink>
                </td>
                <td role="cell" data-label="Status">
                  {statusLabel[u.status]}
                </td>
                <td role="cell" data-label="Description" className="description">
                  {u.description}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
