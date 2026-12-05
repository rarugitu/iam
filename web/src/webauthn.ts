// Converts between go-webauthn's JSON (binary fields as base64url) and the
// browser's navigator.credentials API (ArrayBuffers). PRD §5.2, §7.

import { ApiError } from "./api";
import { fromBytes, toBytes } from "./base64url";
import { somethingWentWrong } from "./errors";
import { messages } from "./i18n";

const t = messages({
  en: {
    newPasskeyName: "Passkey",
    cancelled: "The passkey request was cancelled or timed out. Please try again.",
    alreadyRegistered: "This passkey is already registered.",
    browserFailed: "Your browser could not use a passkey here. Please try again.",
  },
  pl: {
    newPasskeyName: "Klucz dostępu",
    cancelled: "Anulowano lub upłynął czas oczekiwania na klucz dostępu. Spróbuj ponownie.",
    alreadyRegistered: "Ten klucz dostępu jest już zarejestrowany.",
    browserFailed: "Przeglądarka nie mogła tu użyć klucza dostępu. Spróbuj ponownie.",
  },
});

// newPasskeyName is the name a new passkey is stored with, in the page's
// language (LANG §5.9): the finish requests send it, and the user can
// rename it.
export const newPasskeyName = t.newPasskeyName;

type JSONDescriptor = { type: PublicKeyCredentialType; id: string; transports?: AuthenticatorTransport[] };

export type CreationOptionsJSON = {
  publicKey: Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> & {
    challenge: string;
    user: { id: string; name: string; displayName: string };
    excludeCredentials?: JSONDescriptor[];
  };
};

export type RequestOptionsJSON = {
  publicKey: Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> & {
    challenge: string;
    allowCredentials?: JSONDescriptor[];
  };
};

function descriptors(list: JSONDescriptor[] | undefined): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((d) => ({ ...d, id: toBytes(d.id) }));
}

// What the browser returns when it has no credential to give: treated
// like the user cancelling.
function cancelled(): DOMException {
  return new DOMException("no credential", "NotAllowedError");
}

// The credential from navigator.credentials.create as JSON for the finish
// endpoints; id is its credential ID, base64url.
export type CreatedPasskey = { id: string } & Record<string, unknown>;

// createPasskey runs navigator.credentials.create and returns the
// credential as JSON for /api/enroll/finish or /api/passkeys/finish.
async function createPasskey(opts: CreationOptionsJSON): Promise<CreatedPasskey> {
  const pk = opts.publicKey;
  const cred = await navigator.credentials.create({
    publicKey: {
      ...pk,
      challenge: toBytes(pk.challenge),
      user: { ...pk.user, id: toBytes(pk.user.id) },
      excludeCredentials: descriptors(pk.excludeCredentials),
    },
  });
  if (!(cred instanceof PublicKeyCredential)) {
    throw cancelled();
  }
  const res = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: fromBytes(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: fromBytes(res.clientDataJSON),
      attestationObject: fromBytes(res.attestationObject),
      transports: res.getTransports(),
    },
  };
}

// registerPasskey creates a passkey with opts and hands it to finish, the
// API call that stores it (PRD §5.2). The device keeps the passkey as soon
// as it is made, so when the server refuses it (for instance its ceremony
// was lost to a restart: ceremonies live in memory) the device would offer
// a passkey iam doesn't know. Then it tells the device to drop it with
// PublicKeyCredential.signalUnknownCredential, where the browser has it.
// Only answers that mean nothing was stored count: 400 (ceremony missing
// or expired, passkey rejected), 401 (signed out) and 404 (link
// unusable). Never a 409, iam's answer for a passkey it has stored (also
// to the same finish sent again after it was stored: the server checks
// before refusing a used-up ceremony or link), a 5xx or a network error:
// telling the device to drop a passkey iam does know would lock its user
// out.
export async function registerPasskey(
  opts: CreationOptionsJSON,
  finish: (credential: CreatedPasskey) => Promise<unknown>,
): Promise<void> {
  const credential = await createPasskey(opts);
  try {
    await finish(credential);
  } catch (err) {
    if (err instanceof ApiError && [400, 401, 404].includes(err.status)) {
      forgetPasskey(opts.publicKey.rp.id ?? window.location.hostname, credential.id);
    }
    throw err;
  }
}

// forgetPasskey signals that iam doesn't know credentialId, if the
// browser supports it. Best-effort: the page's error message stands either
// way.
function forgetPasskey(rpId: string, credentialId: string) {
  if (!("signalUnknownCredential" in PublicKeyCredential)) {
    return;
  }
  try {
    PublicKeyCredential.signalUnknownCredential({ rpId, credentialId }).catch(() => {});
  } catch {
    // not supported after all
  }
}

// getPasskey runs navigator.credentials.get (usernameless: no
// allowCredentials) and returns the assertion as JSON for
// /api/login/finish.
export async function getPasskey(opts: RequestOptionsJSON): Promise<unknown> {
  const pk = opts.publicKey;
  const cred = await navigator.credentials.get({
    publicKey: {
      ...pk,
      challenge: toBytes(pk.challenge),
      allowCredentials: descriptors(pk.allowCredentials),
    },
  });
  if (!(cred instanceof PublicKeyCredential)) {
    throw cancelled();
  }
  const res = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: fromBytes(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: fromBytes(res.clientDataJSON),
      authenticatorData: fromBytes(res.authenticatorData),
      signature: fromBytes(res.signature),
      userHandle: res.userHandle ? fromBytes(res.userHandle) : undefined,
    },
  };
}

// passkeyError turns a thrown value into a user-facing message in the
// page's language: the text for the server's error code (api.ts), fixed wording for the browser's
// DOMExceptions (NotAllowedError on cancel or timeout, InvalidStateError
// for an authenticator in excludeCredentials), and a generic message for
// anything else, so internals never reach the page.
export function passkeyError(err: unknown): string {
  if (err instanceof ApiError) {
    return err.message;
  }
  if (err instanceof DOMException) {
    switch (err.name) {
      case "NotAllowedError":
      case "AbortError":
        return t.cancelled;
      case "InvalidStateError":
        return t.alreadyRegistered;
    }
    return t.browserFailed;
  }
  return somethingWentWrong;
}
