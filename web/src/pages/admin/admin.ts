// Types and helpers shared by the admin pages (PRD §5.7). They mirror the
// JSON of internal/api/admin_users.go.
import { ApiError } from "../../api";

export type Status = "invited" | "active" | "disabled";

export type User = { sub: string; username: string; status: Status; description: string };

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

// errorText is the message to show for a failed request: the server's,
// which is written for admins, or a generic one.
export function errorText(err: unknown): string {
  return err instanceof ApiError ? err.message : "Something went wrong. Please try again.";
}

export const statusLabel: Record<Status, string> = {
  invited: "Invited",
  active: "Active",
  disabled: "Disabled",
};

export const dateTime = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });
export const date = new Intl.DateTimeFormat("en", { dateStyle: "medium" });
