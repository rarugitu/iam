// The error page (PRD §5.7). /authorize never redirects to an app it can't
// verify (PRD §5.4); it sends the browser here instead. The query names one
// of a fixed set of reasons, so a link can't put arbitrary text on an iam
// page. Unknown client routes show "not found". Both end with Home
// (NAV §5.5).
import { useSearchParams } from "react-router";
import { Page } from "./Page";

const reasons: Record<string, string> = {
  client: "The application that sent you here is not registered with iam.",
  redirect_uri: "The application that sent you here asked iam to return to an address it does not know.",
  request: "The sign-in request from the application could not be read.",
  expired: "The sign-in request from the application has expired, was already used, or was started in another browser.",
};

export function ErrorPage({ notFound = false }: { notFound?: boolean }) {
  const [params] = useSearchParams();
  if (notFound) {
    return (
      <Page title="Page not found" homeLink>
        <p>There is no page at this address.</p>
      </Page>
    );
  }
  const message = reasons[params.get("reason") ?? ""] ?? "Something went wrong.";
  return (
    <Page title="Can't continue" homeLink>
      <p>{message}</p>
      <p>Go back to the application and try again, or contact its administrator.</p>
    </Page>
  );
}
