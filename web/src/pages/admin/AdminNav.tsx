// Navigation between the admin list pages (PRD §5.7): users, clients and
// the audit log.
// NavLink marks the current one with aria-current="page".
import { NavLink } from "react-router";
import { messages } from "../../i18n";
import { auditPath, clientsPath, usersPath } from "./admin";

const t = messages({
  en: { label: "Administration", users: "Users", clients: "Clients and roles", audit: "Audit log" },
  pl: { label: "Administracja", users: "Użytkownicy", clients: "Klienci i\u00a0role", audit: "Dziennik audytu" },
});

export function AdminNav() {
  return (
    <nav aria-label={t.label} className="admin-nav">
      <NavLink to={usersPath}>{t.users}</NavLink>
      <NavLink to={clientsPath}>{t.clients}</NavLink>
      <NavLink to={auditPath}>{t.audit}</NavLink>
    </nav>
  );
}
