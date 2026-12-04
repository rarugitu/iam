// The frame every page shares: one card with a heading and an error line
// that screen readers announce (WCAG 2.2 AA, PRD §7).
import { useEffect, type ReactNode } from "react";

type Props = {
  title: string;
  error?: string;
  // wide pages (admin) hold tables and longer forms.
  wide?: boolean;
  children?: ReactNode;
};

export function Page({ title, error, wide, children }: Props) {
  useEffect(() => {
    document.title = `${title} · iam`;
  }, [title]);
  return (
    <main className={wide ? "card wide" : "card"}>
      <p className="brand" aria-hidden="true">
        iam
      </p>
      <h1>{title}</h1>
      {children}
      <p className="error" role="alert">
        {error}
      </p>
    </main>
  );
}
