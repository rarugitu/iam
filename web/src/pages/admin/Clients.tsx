// Admin: clients and roles (PRD §5.1, §5.6, §5.7). Lists every client with
// its roles and registers new public clients; each client links to its own
// page for redirect URIs, post-logout redirect URIs and roles. Roles are
// assigned on the user's page. Loaded lazily (App.tsx), so the login route
// stays small (PRD §7).
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link as RouterLink, useLocation, useNavigate } from "react-router";
import { get, post } from "../../api";
import { messages } from "../../i18n";
import { BusyButton } from "../BusyButton";
import { Page } from "../Page";
import { AdminNav } from "./AdminNav";
import { apiClientsPath, builtInClient, clientPath, errorText, type Client } from "./admin";

const t = messages({
  en: {
    title: "Clients and roles",
    deleted: (client: string) => `${client} deleted.`,
    created: (client: string) => `${client} created. Open it to add its redirect URIs and roles.`,
    newClient: "New client's client_id",
    clientRule:
      "One client per app, shared by its frontend and its API. 1–64 characters: lowercase letters, digits, dot, underscore and hyphen. It is the tokens' audience and can't be changed later.",
    create: "Create client",
    loading: "Loading clients…",
    caption: "Clients",
    clientID: "client_id",
    roles: "Roles",
    redirectURIs: "Redirect URIs",
    builtIn: " (built-in)",
  },
  pl: {
    title: "Klienci i\u00a0role",
    deleted: (client) => `Usunięto klienta ${client}.`,
    created: (client) => `Utworzono klienta ${client}. Otwórz go, aby dodać adresy przekierowania i\u00a0role.`,
    newClient: "client_id nowego klienta",
    clientRule:
      "Jeden klient na aplikację, wspólny dla jej frontendu i\u00a0API. Od 1 do 64 znaków: małe litery, cyfry, kropka, podkreślenie i\u00a0łącznik. To odbiorca (audience) tokenów i\u00a0nie można go później zmienić.",
    create: "Utwórz klienta",
    loading: "Wczytywanie klientów…",
    caption: "Klienci",
    clientID: "client_id",
    roles: "Role",
    redirectURIs: "Adresy przekierowania",
    builtIn: " (wbudowany)",
  },
});

type ListResponse = { clients: Client[] };

export function Clients() {
  // A client page that deleted its client says so here, once (as Users).
  const location = useLocation();
  const navigate = useNavigate();
  const deleted = (location.state as { deleted?: string } | null)?.deleted;
  const [clients, setClients] = useState<Client[]>();
  const [clientID, setClientID] = useState("");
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
    setClients((await get<ListResponse>(apiClientsPath)).clients);
  }, []);

  useEffect(() => {
    load().catch((err: unknown) => setError(errorText(err)));
  }, [load]);

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setStatus("");
    // Announced with the form usable again, after the list reloads.
    let done = "";
    try {
      await post(apiClientsPath, { client_id: clientID });
      setClientID("");
      done = t.created(clientID);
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
        <label htmlFor="new-client">{t.newClient}</label>
        <p className="muted" id="client-rule">
          {t.clientRule}
        </p>
        <div className="row">
          <input
            id="new-client"
            value={clientID}
            onChange={(e) => setClientID(e.target.value)}
            aria-describedby="client-rule"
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
      {clients === undefined ? (
        !error && <p>{t.loading}</p>
      ) : (
        // Explicit table roles and data-label: on phones the rows stack
        // as labelled blocks (NAV §5.6).
        <table className="list" role="table">
          <caption className="visually-hidden">{t.caption}</caption>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">
                {t.clientID}
              </th>
              <th scope="col" role="columnheader">
                {t.roles}
              </th>
              <th scope="col" role="columnheader">
                {t.redirectURIs}
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {clients.map((c) => (
              <tr key={c.client_id} role="row">
                <td role="cell" data-label={t.clientID}>
                  <RouterLink to={clientPath(c.client_id)}>{c.client_id}</RouterLink>
                  {c.client_id === builtInClient && <span className="muted">{t.builtIn}</span>}
                </td>
                <td role="cell" data-label={t.roles} className="description">
                  {c.roles.join(", ")}
                </td>
                <td role="cell" data-label={t.redirectURIs}>
                  {c.redirect_uris.length}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
