// Admin: audit log viewer (PRD §5.7, §5.8). Shows the chain-verification
// status with what verification can't detect, and the entries newest
// first, a page at a time. The page is in the URL (?before=<entry>), so
// Back and reload keep it. Loaded lazily (App.tsx), so the login route
// stays small (PRD §7).
import { useEffect, useRef, useState } from "react";
import { Link as RouterLink, useSearchParams } from "react-router";
import { get } from "../../api";
import { Page } from "../Page";
import { AdminNav } from "./AdminNav";
import { longDateTime, messages } from "../../i18n";
import { apiAuditPath, auditPath, errorText } from "./admin";

type Entry = {
  seq: number;
  time: number;
  actor: string;
  actor_name?: string;
  action: string;
  target: string;
  target_name?: string;
  client_ip: string;
  details: string;
};

type ListResponse = { entries: Entry[]; next: number };

type Verification = {
  first: number;
  head: number;
  head_hash: string;
  ok: boolean;
  broken_seq?: number;
  reason?: string;
  rekeyed?: number;
};

const actorLabel: Record<string, string> = { cli: "CLI", system: "system" };

// Why verification failed: the audit chain's failure codes, which the API
// returns as reason (internal/audit Fail*, LANG §5.4). internal/api's
// TestVerificationReasonsHaveUIText fails if a code has no line here.
const reasons = messages({
  en: {
    missing: "missing",
    prev_hash_mismatch: "prev_hash does not match the previous entry",
    hash_mismatch: "hash does not match the entry",
    malformed_anchor: "malformed audit.pruned or audit.rekeyed entry",
    replaced: "an entry iam verified was removed or replaced",
    pruned_present: "present although an earlier audit.pruned entry deleted it",
  },
  pl: {
    missing: "brak wpisu",
    prev_hash_mismatch: "prev_hash nie zgadza się z\u00a0poprzednim wpisem",
    hash_mismatch: "hash nie zgadza się z\u00a0wpisem",
    malformed_anchor: "nieprawidłowy wpis audit.pruned lub audit.rekeyed",
    replaced: "wpis już zweryfikowany przez iam został usunięty lub zastąpiony",
    pruned_present: "wpis istnieje, choć wcześniejszy wpis audit.pruned go usunął",
  },
});

function reasonText(code = ""): string {
  return Object.hasOwn(reasons, code) ? reasons[code as keyof typeof reasons] : code;
}

export function Audit() {
  const [params] = useSearchParams();
  const before = params.get("before") ?? "";
  // The loaded page remembers which before it is for, so a page change
  // never shows the previous page's entries under the new URL.
  const [loaded, setLoaded] = useState<{ before: string; res: ListResponse }>();
  const page = loaded?.before === before ? loaded.res : undefined;
  const [verification, setVerification] = useState<Verification>();
  const [error, setError] = useState("");
  const [verifyError, setVerifyError] = useState("");
  const entriesHeading = useRef<HTMLHeadingElement>(null);
  const pageChanged = useRef(false);

  // Verification reads the whole chain, so it runs once per visit, not
  // per page.
  useEffect(() => {
    get<Verification>(`${apiAuditPath}/verification`)
      .then(setVerification)
      .catch((err: unknown) => setVerifyError(errorText(err)));
  }, []);

  useEffect(() => {
    let current = true;
    // After moving between pages (not on the first load), focus goes to
    // the new entries.
    const focus = pageChanged.current;
    pageChanged.current = true;
    setError("");
    const query = before ? `?before=${encodeURIComponent(before)}` : "";
    get<ListResponse>(apiAuditPath + query)
      .then((res) => {
        if (!current) return;
        setLoaded({ before, res });
        if (focus) entriesHeading.current?.focus();
      })
      .catch((err: unknown) => {
        if (current) setError(errorText(err));
      });
    return () => {
      current = false;
    };
  }, [before]);

  return (
    <Page title="Audit log" error={error} wide>
      <AdminNav />
      <h2>Chain verification</h2>
      <VerificationStatus verification={verification} error={verifyError} />
      <div className="note">
        <p>Verification can't detect:</p>
        <ul>
          <li>
            Removal of the newest entries. Compare the newest entry and its hash above with the copy in the cluster's
            logs, where iam writes every entry as structured JSON.
          </li>
          <li>Anything done by someone who holds the master key: they can rewrite entries and recompute the chain.</li>
          <li>
            Until the next daily full verification, changes to entries that an earlier check already verified.
            Verification is incremental, but an entry deleted from the middle of the log still shows at once.
          </li>
        </ul>
      </div>
      <h2 tabIndex={-1} ref={entriesHeading}>
        Entries
      </h2>
      <p className="muted">
        Client IP is the address iam sees. Behind Traefik TLS passthrough that is Traefik's address, not the user's.
      </p>
      {page === undefined ? (
        !error && <p>Loading entries…</p>
      ) : page.entries.length === 0 ? (
        <p>No entries.</p>
      ) : (
        // Explicit table roles and data-label: on phones the rows stack
        // as labelled blocks (NAV §5.6).
        <table className="list audit" role="table">
          <caption className="visually-hidden">Audit log entries, newest first</caption>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">
                Entry
              </th>
              <th scope="col" role="columnheader">
                Time
              </th>
              <th scope="col" role="columnheader">
                Actor
              </th>
              <th scope="col" role="columnheader">
                Action
              </th>
              <th scope="col" role="columnheader">
                Target
              </th>
              <th scope="col" role="columnheader">
                Details
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {page.entries.map((e) => (
              <tr key={e.seq} role="row">
                <th scope="row" role="rowheader" data-label="Entry">
                  {e.seq}
                </th>
                <td role="cell" data-label="Time">
                  <time dateTime={new Date(e.time * 1000).toISOString()}>{longDateTime.format(e.time * 1000)}</time>
                </td>
                <td role="cell" data-label="Actor">
                  <Name name={e.actor_name ?? actorLabel[e.actor]} raw={e.actor} />
                  {e.client_ip && <span className="muted"> from {e.client_ip}</span>}
                </td>
                <td role="cell" data-label="Action">
                  {e.action}
                </td>
                <td role="cell" data-label="Target">
                  <Name name={e.target_name} raw={e.target} />
                </td>
                <td role="cell" data-label="Details" className="description">
                  {e.details}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {page && (before || page.next > 0) && (
        <nav aria-label="Audit log pages" className="row pager">
          {before && <RouterLink to={auditPath}>Newest entries</RouterLink>}
          {page.next > 0 && <RouterLink to={`${auditPath}?before=${page.next}`}>Older entries</RouterLink>}
        </nav>
      )}
    </Page>
  );
}

// Name shows a username, or the raw value (a deleted user's sub, a client
// ID, a key ID) when there is none.
function Name({ name, raw }: { name?: string; raw: string }) {
  return name ? <>{name}</> : <span className="mono">{raw}</span>;
}

function VerificationStatus({ verification: v, error }: { verification?: Verification; error: string }) {
  if (error) {
    return (
      <p className="error" role="alert">
        Verification could not run: {error}
      </p>
    );
  }
  // The result sentence is announced when it arrives; the hash is not.
  return (
    <>
      <p role="status" className={v && !v.ok ? "broken" : undefined}>
        {v === undefined
          ? "Verifying the chain…"
          : v.head === 0
            ? "The log is empty."
            : v.ok
              ? `Verified: entries ${v.first} to ${v.head} are intact.`
              : `Verification failed at entry ${v.broken_seq}: ${reasonText(v.reason)}. The log has been changed outside iam.`}
      </p>
      {v?.rekeyed !== undefined ? (
        <p>
          Entries up to {v.rekeyed} were written under a replaced master key and can't be verified. The newest
          audit.rekeyed entry records the last of them, and verification starts from it. They are deleted after the
          one-year retention period like other entries.
        </p>
      ) : (
        v !== undefined &&
        v.first > 1 && (
          <p>
            Entries before {v.first} were deleted after the one-year retention period. The newest audit.pruned entry
            records the last one deleted, and verification starts from it.
          </p>
        )
      )}
      {v !== undefined && v.head > 0 && (
        <dl className="facts">
          <dt>Newest entry</dt>
          <dd>{v.head}</dd>
          <dt>Its hash</dt>
          <dd className="mono">{v.head_hash}</dd>
        </dl>
      )}
    </>
  );
}
