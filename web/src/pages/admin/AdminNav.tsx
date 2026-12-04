// Navigation between the admin list pages (PRD §5.7): users and clients.
// NavLink marks the current one with aria-current="page".
import { NavLink } from "react-router";
import { clientsPath, usersPath } from "./admin";

export function AdminNav() {
  return (
    <nav aria-label="Administration" className="admin-nav">
      <NavLink to={usersPath}>Users</NavLink>
      <NavLink to={clientsPath}>Clients and roles</NavLink>
    </nav>
  );
}
