// The signed-out page (PRD §5.3, §5.7): where a logout ends when the app
// gave no post-logout redirect URI that iam could accept.
import { Page } from "./Page";

export function SignedOut() {
  return (
    <Page title="Signed out">
      <p>You are signed out of iam.</p>
      <p>Applications you signed in to with iam notice within 10 minutes. Sign out of them too on a shared device.</p>
    </Page>
  );
}
