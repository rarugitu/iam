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

const t = messages({
  en: {
    title: "Audit log",
    verification: "Chain verification",
    cantDetect: "Verification can't detect:",
    newestRemoved:
      "Removal of the newest entries. Compare the newest entry and its hash above with the copy in the cluster's logs, where iam writes every entry as structured JSON.",
    masterKey: "Anything done by someone who holds the master key: they can rewrite entries and recompute the chain.",
    verifiedChanged:
      "Until the next daily full verification, changes to entries that an earlier check already verified. Verification is incremental, but an entry deleted from the middle of the log still shows at once.",
    entries: "Entries",
    clientIP: "Client IP is the address iam sees. Behind Traefik TLS passthrough that is Traefik's address, not the user's.",
    loading: "Loading entries…",
    noEntries: "No entries.",
    caption: "Audit log entries, newest first",
    entry: "Entry",
    time: "Time",
    actor: "Actor",
    action: "Action",
    target: "Target",
    details: "Details",
    from: (ip: string) => ` from ${ip}`,
    pages: "Audit log pages",
    newest: "Newest entries",
    older: "Older entries",
    cli: "CLI",
    system: "system",
    couldNotRun: (error: string) => `Verification could not run: ${error}`,
    verifying: "Verifying the chain…",
    empty: "The log is empty.",
    intact: (first: number, head: number) => `Verified: entries ${first} to ${head} are intact.`,
    failed: (seq: number | undefined, reason: string) =>
      `Verification failed at entry ${seq}: ${reason}. The log has been changed outside iam.`,
    rekeyed: (last: number) =>
      `Entries up to ${last} were written under a replaced master key and can't be verified. The newest audit.rekeyed entry records the last of them, and verification starts from it. They are deleted after the one-year retention period like other entries.`,
    pruned: (first: number) =>
      `Entries before ${first} were deleted after the one-year retention period. The newest audit.pruned entry records the last one deleted, and verification starts from it.`,
    newestEntry: "Newest entry",
    itsHash: "Its hash",
  },
  pl: {
    title: "Dziennik audytu",
    verification: "Weryfikacja łańcucha",
    cantDetect: "Weryfikacja nie wykryje:",
    newestRemoved:
      "Usunięcia najnowszych wpisów. Porównaj najnowszy wpis i\u00a0jego hash powyżej z\u00a0kopią w\u00a0logach klastra, do których iam zapisuje każdy wpis jako ustrukturyzowany JSON.",
    masterKey: "Zmian wprowadzonych przez kogoś, kto ma klucz główny: można nim przepisać wpisy i\u00a0ponownie obliczyć łańcuch.",
    verifiedChanged:
      "Do następnej codziennej pełnej weryfikacji – zmian we wpisach, które wcześniejsze sprawdzenie już zweryfikowało. Weryfikacja jest przyrostowa, ale wpis usunięty ze środka dziennika widać od razu.",
    entries: "Wpisy",
    clientIP:
      "Adres IP klienta to adres, który widzi iam. Za Traefikiem z\u00a0TLS passthrough jest to adres Traefika, a\u00a0nie użytkownika.",
    loading: "Wczytywanie wpisów…",
    noEntries: "Brak wpisów.",
    caption: "Wpisy dziennika audytu, od najnowszych",
    entry: "Wpis",
    time: "Czas",
    actor: "Wykonawca",
    action: "Akcja",
    target: "Cel",
    details: "Szczegóły",
    from: (ip) => ` z\u00a0adresu ${ip}`,
    pages: "Strony dziennika audytu",
    newest: "Najnowsze wpisy",
    older: "Starsze wpisy",
    cli: "CLI",
    system: "system",
    couldNotRun: (error) => `Nie udało się przeprowadzić weryfikacji: ${error}`,
    verifying: "Weryfikowanie łańcucha…",
    empty: "Dziennik jest pusty.",
    intact: (first, head) => `Zweryfikowano: wpisy od ${first} do ${head} są nienaruszone.`,
    failed: (seq, reason) =>
      `Weryfikacja nie powiodła się przy wpisie ${seq}: ${reason}. Dziennik został zmieniony poza iam.`,
    rekeyed: (last) =>
      `Wpisy do ${last} włącznie zapisano z\u00a0użyciem zastąpionego klucza głównego, więc nie można ich zweryfikować. Najnowszy wpis audit.rekeyed wskazuje ostatni z\u00a0nich i\u00a0od niego zaczyna się weryfikacja. Tak jak pozostałe wpisy, zostaną usunięte po rocznym okresie przechowywania.`,
    pruned: (first) =>
      `Wpisy wcześniejsze niż ${first} usunięto po rocznym okresie przechowywania. Najnowszy wpis audit.pruned wskazuje ostatni usunięty i\u00a0od niego zaczyna się weryfikacja.`,
    newestEntry: "Najnowszy wpis",
    itsHash: "Jego hash",
  },
});

const actorLabel: Record<string, string> = { cli: t.cli, system: t.system };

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
    <Page title={t.title} error={error} wide>
      <AdminNav />
      <h2>{t.verification}</h2>
      <VerificationStatus verification={verification} error={verifyError} />
      <div className="note">
        <p>{t.cantDetect}</p>
        <ul>
          <li>{t.newestRemoved}</li>
          <li>{t.masterKey}</li>
          <li>{t.verifiedChanged}</li>
        </ul>
      </div>
      <h2 tabIndex={-1} ref={entriesHeading}>
        {t.entries}
      </h2>
      <p className="muted">{t.clientIP}</p>
      {page === undefined ? (
        !error && <p>{t.loading}</p>
      ) : page.entries.length === 0 ? (
        <p>{t.noEntries}</p>
      ) : (
        // Explicit table roles and data-label: on phones the rows stack
        // as labelled blocks (NAV §5.6).
        <table className="list audit" role="table">
          <caption className="visually-hidden">{t.caption}</caption>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">
                {t.entry}
              </th>
              <th scope="col" role="columnheader">
                {t.time}
              </th>
              <th scope="col" role="columnheader">
                {t.actor}
              </th>
              <th scope="col" role="columnheader">
                {t.action}
              </th>
              <th scope="col" role="columnheader">
                {t.target}
              </th>
              <th scope="col" role="columnheader">
                {t.details}
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {page.entries.map((e) => (
              <tr key={e.seq} role="row">
                <th scope="row" role="rowheader" data-label={t.entry}>
                  {e.seq}
                </th>
                <td role="cell" data-label={t.time}>
                  <time dateTime={new Date(e.time * 1000).toISOString()}>{longDateTime.format(e.time * 1000)}</time>
                </td>
                <td role="cell" data-label={t.actor}>
                  <Name name={e.actor_name ?? actorLabel[e.actor]} raw={e.actor} />
                  {e.client_ip && <span className="muted">{t.from(e.client_ip)}</span>}
                </td>
                <td role="cell" data-label={t.action}>
                  {e.action}
                </td>
                <td role="cell" data-label={t.target}>
                  <Name name={e.target_name} raw={e.target} />
                </td>
                <td role="cell" data-label={t.details} className="description">
                  {e.details}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {page && (before || page.next > 0) && (
        <nav aria-label={t.pages} className="row pager">
          {before && <RouterLink to={auditPath}>{t.newest}</RouterLink>}
          {page.next > 0 && <RouterLink to={`${auditPath}?before=${page.next}`}>{t.older}</RouterLink>}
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
        {t.couldNotRun(error)}
      </p>
    );
  }
  // The result sentence is announced when it arrives; the hash is not.
  return (
    <>
      <p role="status" className={v && !v.ok ? "broken" : undefined}>
        {v === undefined
          ? t.verifying
          : v.head === 0
            ? t.empty
            : v.ok
              ? t.intact(v.first, v.head)
              : t.failed(v.broken_seq, reasonText(v.reason))}
      </p>
      {v?.rekeyed !== undefined ? (
        <p>{t.rekeyed(v.rekeyed)}</p>
      ) : (
        v !== undefined &&
        v.first > 1 && <p>{t.pruned(v.first)}</p>
      )}
      {v !== undefined && v.head > 0 && (
        <dl className="facts">
          <dt>{t.newestEntry}</dt>
          <dd>{v.head}</dd>
          <dt>{t.itsHash}</dt>
          <dd className="mono">{v.head_hash}</dd>
        </dl>
      )}
    </>
  );
}
