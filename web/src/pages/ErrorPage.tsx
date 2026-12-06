// The error page (PRD §5.7). /authorize never redirects to an app it can't
// verify (PRD §5.4); it sends the browser here instead. The query names one
// of a fixed set of reasons, so a link can't put arbitrary text on an iam
// page. Unknown client routes show "not found". Both end with Home
// (NAV §5.5).
import { useSearchParams } from "react-router";
import { messages } from "../i18n";
import { Page } from "./Page";

// The fixed reasons are the ones oidc/authorize.go sends.
const reasons = messages({
  en: {
    client: "The application that sent you here is not registered with iam.",
    redirect_uri: "The application that sent you here asked iam to return to an address it does not know.",
    request: "The sign-in request from the application could not be read.",
    expired:
      "The sign-in request from the application has expired, was already used, or was started in another browser.",
    busy:
      "iam is very busy right now, and the sign-in request from the application was lost. You are signed in to iam, so starting again from the application should go straight through.",
  },
  pl: {
    client: "Aplikacja, która Cię tu przekierowała, nie jest zarejestrowana w\u00a0iam.",
    redirect_uri: "Aplikacja, która Cię tu przekierowała, poprosiła iam o\u00a0przekierowanie pod adres, którego iam nie zna.",
    request: "Nie udało się odczytać żądania logowania od aplikacji.",
    expired: "Żądanie logowania od aplikacji wygasło, zostało już użyte albo rozpoczęto je w\u00a0innej przeglądarce.",
    busy:
      "Serwer iam jest teraz bardzo obciążony i\u00a0żądanie logowania od aplikacji przepadło. Logowanie w\u00a0iam się powiodło, więc gdy zaczniesz ponownie w\u00a0aplikacji, wszystko powinno od razu przejść dalej.",
  },
});

const t = messages({
  en: {
    notFound: "Page not found",
    noPage: "There is no page at this address.",
    failed: "Something went wrong.",
    cantContinue: "Can't continue",
    goBack: "Go back to the application and try again, or contact its administrator.",
  },
  pl: {
    notFound: "Nie znaleziono strony",
    noPage: "Pod tym adresem nie ma żadnej strony.",
    failed: "Coś poszło nie tak.",
    cantContinue: "Nie można kontynuować",
    goBack: "Wróć do aplikacji i\u00a0spróbuj ponownie albo skontaktuj się z\u00a0jej administratorem.",
  },
});

export function ErrorPage({ notFound = false }: { notFound?: boolean }) {
  const [params] = useSearchParams();
  if (notFound) {
    return (
      <Page title={t.notFound} homeLink>
        <p>{t.noPage}</p>
      </Page>
    );
  }
  const reason = params.get("reason") ?? "";
  const message = Object.hasOwn(reasons, reason) ? reasons[reason as keyof typeof reasons] : t.failed;
  return (
    <Page title={t.cantContinue} homeLink>
      <p>{message}</p>
      <p>{t.goBack}</p>
    </Page>
  );
}
