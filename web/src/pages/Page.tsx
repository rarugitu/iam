// The frame every page shares: one card with a heading and an error line
// that screen readers announce (WCAG 2.2 AA, PRD §7), centred in the space
// below the top bar when there is one (NAV §5.2).
// After an in-app navigation to another page, focus moves to the heading,
// so it doesn't stay on a link that is gone or fall to the body (NAV §5.7,
// WCAG 2.4.3). A full page load starts at the top as usual (the router's
// first location has the key "default"). Changes of the query alone (audit
// paging) or of history state keep focus where the page puts it.
// Pages without the top bar end with a Home link (homeLink, NAV §5.5),
// after the error line, so even an error page offers a way on.
import { useEffect, useRef, type ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { messages } from "../i18n";

const t = messages({ en: { home: "Home" }, pl: { home: "Strona główna" } });

type Props = {
  title: string;
  error?: string;
  // wide pages (admin) hold tables and longer forms.
  wide?: boolean;
  // focusHeading moves focus to the heading when the page appears in
  // place of another one at the same address (WCAG 2.4.3).
  focusHeading?: boolean;
  // homeLink ends the card with "Home", to / (which picks My passkeys or
  // the login page, NAV §5.1).
  homeLink?: boolean;
  children?: ReactNode;
};

export function Page({ title, error, wide, focusHeading, homeLink, children }: Props) {
  const heading = useRef<HTMLHeadingElement>(null);
  const { key, pathname } = useLocation();
  // The key is read when the page changes, not tracked by itself.
  const navigated = key !== "default";
  useEffect(() => {
    document.title = `${title} · iam`;
  }, [title]);
  useEffect(() => {
    if (focusHeading) heading.current?.focus();
  }, [focusHeading]);
  // Runs on mount and when the path changes; navigated is deliberately
  // not a dependency.
  useEffect(() => {
    if (navigated) heading.current?.focus();
  }, [pathname]);
  return (
    <div className="page">
      <main className={wide ? "card wide" : "card"}>
        <p className="brand" aria-hidden="true">
          iam
        </p>
        <h1 ref={heading} tabIndex={-1}>
          {title}
        </h1>
        {children}
        <p className="error" role="alert">
          {error}
        </p>
        {homeLink && (
          <p className="exit">
            <Link to="/" className="button-link">
              {t.home}
            </Link>
          </p>
        )}
      </main>
    </div>
  );
}
