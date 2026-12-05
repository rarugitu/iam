// A freshly issued enrollment or re-enroll link (PRD §5.2, §5.7): the
// copyable URL and its QR code. The server returns the link only once, so
// it is shown until the admin leaves the page or changes the user.
import { useState, type ReactNode } from "react";
import { dateTime, messages } from "../../i18n";
import type { Link } from "./admin";
import { Qr } from "./Qr";

const t = messages({
  en: {
    enrollTitle: (username: string) => `Enrollment link for ${username}`,
    reenrollTitle: (username: string) => `Re-enroll link for ${username}`,
    copied: "Link copied.",
    copyFailed: "Copying failed. Select the link and copy it.",
    valid: (until: ReactNode, username: string) => (
      <>
        Valid until {until}, for one use. Anyone with this link can register a passkey as {username}: give it only to
        them.
      </>
    ),
    reenrollEffect: (username: string) => ` Using it deletes ${username}'s current passkeys and ends their sessions.`,
    link: "Link",
    copy: "Copy link",
    enrollQr: (username: string) => `QR code of the enrollment link for ${username}`,
    reenrollQr: (username: string) => `QR code of the re-enroll link for ${username}`,
  },
  pl: {
    enrollTitle: (username) => `Link rejestracyjny dla użytkownika ${username}`,
    reenrollTitle: (username) => `Link do ponownej rejestracji dla użytkownika ${username}`,
    copied: "Skopiowano link.",
    copyFailed: "Nie udało się skopiować. Zaznacz link i\u00a0skopiuj go ręcznie.",
    valid: (until, username) => (
      <>
        Ważny do {until}, jednorazowy. Każdy, kto ma ten link, może zarejestrować klucz dostępu do konta {username}:
        przekaż go tylko osobie, do której należy to konto.
      </>
    ),
    reenrollEffect: (username) =>
      ` Użycie go usunie obecne klucze dostępu konta ${username} i\u00a0zakończy wszystkie sesje tego konta.`,
    link: "Link",
    copy: "Kopiuj link",
    enrollQr: (username) => `Kod QR linku rejestracyjnego dla użytkownika ${username}`,
    reenrollQr: (username) => `Kod QR linku do ponownej rejestracji dla użytkownika ${username}`,
  },
});

type Props = { username: string; link: Link };

export function LinkPanel({ username, link }: Props) {
  const [copied, setCopied] = useState("");
  const expires = new Date(link.expires_at * 1000);
  const enroll = link.kind === "enroll";

  async function copy() {
    try {
      await navigator.clipboard.writeText(link.url);
      setCopied(t.copied);
    } catch {
      setCopied(t.copyFailed);
    }
  }

  return (
    <section className="note link-panel" aria-labelledby="link-title">
      <h2 id="link-title">{enroll ? t.enrollTitle(username) : t.reenrollTitle(username)}</h2>
      <p>
        {t.valid(<time dateTime={expires.toISOString()}>{dateTime.format(expires)}</time>, username)}
        {!enroll && t.reenrollEffect(username)}
      </p>
      <label htmlFor="link-url">{t.link}</label>
      <input id="link-url" value={link.url} readOnly onFocus={(e) => e.target.select()} spellCheck={false} />
      <div className="actions">
        <button type="button" className="secondary" onClick={copy}>
          {t.copy}
        </button>
      </div>
      <p className="status" role="status">
        {copied}
      </p>
      <Qr text={link.url} label={enroll ? t.enrollQr(username) : t.reenrollQr(username)} />
    </section>
  );
}
