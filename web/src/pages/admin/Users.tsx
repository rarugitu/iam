// Admin: users (PRD §5.1, §5.7). Lists every user and creates new ones; a
// new user is invited, and their enrollment link (with QR) is shown right
// here. Each user links to their own page for the other actions. Loaded
// lazily (App.tsx), so the login route stays small (PRD §7).
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link as RouterLink, useLocation, useNavigate } from "react-router";
import { get, post } from "../../api";
import { messages } from "../../i18n";
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import { AdminNav } from "./AdminNav";
import { errorText, statusLabel, userPath, type Link, type ListedUser, type User } from "./admin";
import { LinkPanel } from "./LinkPanel";

const t = messages({
  en: {
    title: "Users",
    deleted: (username: string) => `${username} deleted.`,
    created: (username: string) => `${username} created.`,
    newUsername: "New user's username",
    usernameRule: "1–64 characters: lowercase letters, digits, dot, underscore and hyphen. It can't be changed later.",
    create: "Create user",
    loading: "Loading users…",
    username: "Username",
    status: "Status",
    description: "Description",
    admin: "Administrator",
  },
  pl: {
    title: "Użytkownicy",
    deleted: (username) => `Usunięto użytkownika ${username}.`,
    created: (username) => `Utworzono użytkownika ${username}.`,
    newUsername: "Nazwa nowego użytkownika",
    usernameRule:
      "Od 1 do 64 znaków: małe litery, cyfry, kropka, podkreślnik i\u00a0łącznik. Nie można jej później zmienić.",
    create: "Utwórz użytkownika",
    loading: "Wczytywanie użytkowników…",
    username: "Nazwa użytkownika",
    status: "Stan",
    description: "Opis",
    admin: "Administrator",
  },
});

type ListResponse = { users: ListedUser[] };
type CreateResponse = { user: User; link: Link };

export function Users() {
  // A user page that deleted a user says so here, once: the message is
  // set after mount, so the live region announces it, and the history
  // entry's state is cleared, so a reload or Back doesn't repeat it.
  const location = useLocation();
  const navigate = useNavigate();
  const deleted = (location.state as { deleted?: string } | null)?.deleted;
  const [users, setUsers] = useState<ListedUser[]>();
  const [username, setUsername] = useState("");
  const [created, setCreated] = useState<CreateResponse>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => {
    if (deleted) {
      setStatus(t.deleted(deleted));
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
      done = t.created(res.user.username);
      await load();
    } catch (err) {
      setError(errorText(err));
    }
    setStatus(done);
    setBusy(false);
  }

  return (
    <Page title={t.title} error={error} wide>
      <AdminNav />
      <form onSubmit={create} className="inline-form">
        <label htmlFor="new-username">{t.newUsername}</label>
        <p className="muted" id="username-rule">
          {t.usernameRule}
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
            {t.create}
          </BusyButton>
        </div>
      </form>
      <p className="status" role="status">
        {status}
      </p>
      {created && <LinkPanel username={created.user.username} link={created.link} />}
      {users === undefined ? (
        !error && <p>{t.loading}</p>
      ) : (
        // Explicit table roles and data-label: on phones the rows stack
        // as labelled blocks (NAV §5.6), and CSS display changes drop
        // table semantics in some browsers.
        <table className="list" role="table">
          <caption className="visually-hidden">{t.title}</caption>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">
                {t.username}
              </th>
              <th scope="col" role="columnheader">
                {t.status}
              </th>
              <th scope="col" role="columnheader">
                {t.description}
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {users.map((u) => (
              <tr key={u.sub} role="row">
                <td role="cell" data-label={t.username}>
                  <RouterLink to={userPath(u.sub)}>{u.username}</RouterLink>
                  {u.admin && (
                    // A star after an admin's username (owner request),
                    // drawn by CSS; screen readers get the word instead.
                    <span className="admin-mark" title={t.admin}>
                      <span className="visually-hidden">{t.admin}</span>
                    </span>
                  )}
                </td>
                <td role="cell" data-label={t.status}>
                  {statusLabel[u.status]}
                </td>
                <td role="cell" data-label={t.description} className="description">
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
