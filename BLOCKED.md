

## M3.R2-followup: should removing a passkey also end the user's sessions?
- Date: 2026-12-04
- What blocks it: spec gap, found by the independent M3 review. Removing a passkey (admin or My passkeys) leaves every session alive. A stolen, signed-in device stays signed in for up to 7 days (silent renewal counts as activity, §5.3), and because adding a passkey needs no re-authentication (§12.1), it can add its own passkey and keep access for good. Today the admin must also press "End sessions", and a user who removes a lost device's passkey from My passkeys has no way to end that device's session. M3.R2 only fixes the wording; changing the behaviour needs a PRD decision.
- Options:
  - A. Removing a passkey (admin or self) ends all of that user's sessions except the current browser's, in the same transaction, audited as `session.ended`. Simple and safe; the user re-signs in on other devices.
  - B. Admin removal ends all the user's sessions; self-service removal offers "Also sign out other browsers" (default on).
  - C. Keep as is (wording fixed by M3.R2); rely on admins pressing "End sessions".
- Recommendation: A. It closes the stolen-device path with the least UI.
- Tasks skipped because of it: none; implement as a new task once §5.2/§5.3 are amended.
