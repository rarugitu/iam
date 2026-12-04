// The frame every page shares: one card with a heading and an error line
// that screen readers announce (WCAG 2.2 AA, PRD §7).
import { useEffect, useRef, type ReactNode } from "react";

type Props = {
  title: string;
  error?: string;
  // wide pages (admin) hold tables and longer forms.
  wide?: boolean;
  // focusHeading moves focus to the heading when the page appears in
  // place of another one, so it doesn't fall to the body (WCAG 2.4.3).
  focusHeading?: boolean;
  children?: ReactNode;
};

export function Page({ title, error, wide, focusHeading, children }: Props) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${title} · iam`;
  }, [title]);
  useEffect(() => {
    if (focusHeading) heading.current?.focus();
  }, [focusHeading]);
  return (
    <main className={wide ? "card wide" : "card"}>
      <p className="brand" aria-hidden="true">
        iam
      </p>
      <h1 ref={heading} tabIndex={focusHeading ? -1 : undefined}>
        {title}
      </h1>
      {children}
      <p className="error" role="alert">
        {error}
      </p>
    </main>
  );
}
