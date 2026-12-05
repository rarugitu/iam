// A freshly issued enrollment or re-enroll link (PRD §5.2, §5.7): the
// copyable URL and its QR code. The server returns the link only once, so
// it is shown until the admin leaves the page or changes the user.
import { useState } from "react";
import { dateTime } from "../../i18n";
import type { Link } from "./admin";
import { Qr } from "./Qr";

type Props = { username: string; link: Link };

export function LinkPanel({ username, link }: Props) {
  const [copied, setCopied] = useState("");
  const expires = new Date(link.expires_at * 1000);
  const enroll = link.kind === "enroll";
  const title = enroll ? "Enrollment link" : "Re-enroll link";

  async function copy() {
    try {
      await navigator.clipboard.writeText(link.url);
      setCopied("Link copied.");
    } catch {
      setCopied("Copying failed. Select the link and copy it.");
    }
  }

  return (
    <section className="note link-panel" aria-labelledby="link-title">
      <h2 id="link-title">
        {title} for {username}
      </h2>
      <p>
        Valid until <time dateTime={expires.toISOString()}>{dateTime.format(expires)}</time>, for one use. Anyone with
        this link can register a passkey as {username}: give it only to them.
        {!enroll && ` Using it deletes ${username}'s current passkeys and ends their sessions.`}
      </p>
      <label htmlFor="link-url">Link</label>
      <input id="link-url" value={link.url} readOnly onFocus={(e) => e.target.select()} spellCheck={false} />
      <div className="actions">
        <button type="button" className="secondary" onClick={copy}>
          Copy link
        </button>
      </div>
      <p className="status" role="status">
        {copied}
      </p>
      <Qr text={link.url} label={`QR code of the ${title.toLowerCase()} for ${username}`} />
    </section>
  );
}
