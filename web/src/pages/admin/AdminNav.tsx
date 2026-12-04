// Navigation between the admin list pages (PRD §5.7): users, clients and
// the audit log.
// NavLink marks the current one with aria-current="page".
import { NavLink } from "react-router";
import { auditPath, clientsPath, usersPath } from "./admin";

export function AdminNav() {
  return (
    <nav aria-label="Administration" className="admin-nav">
      <NavLink to={usersPath}>Users</NavLink>
      <NavLink to={clientsPath}>Clients and roles</NavLink>
      <NavLink to={auditPath}>Audit log</NavLink>
    </nav>
  );
}
