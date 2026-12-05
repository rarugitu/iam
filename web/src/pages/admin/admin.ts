// Types and helpers shared by the admin pages (PRD §5.7). They mirror the
// JSON of internal/api/admin_users.go, admin_clients.go and admin_audit.go.
import { ApiError } from "../../api";
import { somethingWentWrong } from "../../errors";
import { messages } from "../../i18n";

export type Status = "invited" | "active" | "disabled";

export type User = { sub: string; username: string; status: Status; description: string };

// ListedUser is a user in the users list: admin says they hold admin on iam.
export type ListedUser = User & { admin: boolean };

export type Passkey = { id: number; name: string; created_at: number };

// Link is a freshly issued enrollment (24 h) or re-enroll (1 h) link. The
// URL carries the bearer token in its fragment (PRD §5.2), so it lives in
// component state only: never in the router's history state or storage.
export type Link = { url: string; kind: "enroll" | "reenroll"; expires_at: number };

export const usersPath = "/admin/users";

export function userPath(sub: string): string {
  return `${usersPath}/${encodeURIComponent(sub)}`;
}

export function apiUserPath(sub: string): string {
  return `/api${userPath(sub)}`;
}

// Client is a registered public client (PRD §5.1, §5.4, §5.6). The
// built-in client iam is only a role namespace: it has no URIs, and it and
// its admin role can't be changed.
export type Client = {
  client_id: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  roles: string[];
};

// Assignment is a role a user holds on a client.
export type Assignment = { client_id: string; role: string };

export const builtInClient = "iam";

export const clientsPath = "/admin/clients";
export const apiClientsPath = `/api${clientsPath}`;

// Client IDs and role names are [a-z0-9._-] and never "." or ".."
// (rbac.ValidClientID), so they are safe path segments; encoding is
// belt and braces.
export function clientPath(id: string): string {
  return `${clientsPath}/${encodeURIComponent(id)}`;
}

export function apiClientPath(id: string): string {
  return `/api${clientPath(id)}`;
}

// The audit log viewer (PRD §5.7, §5.8).
export const auditPath = "/admin/audit";
export const apiAuditPath = `/api${auditPath}`;

// errorText is the message to show for a failed request: the text for the
// server's error code (api.ts, LANG §5.4), or a generic one.
export function errorText(err: unknown): string {
  return err instanceof ApiError ? err.message : somethingWentWrong;
}

// In Polish the statuses agree with "konto" (neuter), never with a person
// (LANG §5.7).
export const statusLabel: Record<Status, string> = messages({
  en: { invited: "Invited", active: "Active", disabled: "Disabled" },
  pl: { invited: "Zaproszone", active: "Aktywne", disabled: "Wyłączone" },
});

