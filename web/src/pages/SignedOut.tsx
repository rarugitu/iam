// The signed-out page (PRD §5.3, §5.7): where a logout ends when the app
// gave no post-logout redirect URI that iam could accept, and where Sign out
// in the top bar ends (NAV §5.4). "Sign in again" is its way on: for a
// signed-out user it is also home (NAV §5.5).
import { Link } from "react-router";
import { messages } from "../i18n";
import { Page } from "./Page";

const t = messages({
  en: {
    title: "Signed out",
    done: "You are signed out of iam.",
    apps: "Applications you signed in to with iam notice within 10 minutes. Sign out of them too on a shared device.",
    again: "Sign in again",
  },
  pl: {
    title: "Wylogowano",
    done: "Wylogowano Cię z\u00a0iam.",
    apps: "Aplikacje, do których logujesz się przez iam, zauważą to w\u00a0ciągu 10 minut. Na wspólnym urządzeniu wyloguj się też z\u00a0nich.",
    again: "Zaloguj się ponownie",
  },
});

export function SignedOut() {
  return (
    <Page title={t.title}>
      <p>{t.done}</p>
      <p>{t.apps}</p>
      <p className="exit">
        <Link to="/login" className="button-link">
          {t.again}
        </Link>
      </p>
    </Page>
  );
}
