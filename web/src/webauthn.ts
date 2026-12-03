// Converts between go-webauthn's JSON (binary fields as base64url) and the
// browser's navigator.credentials API (ArrayBuffers). PRD §5.2, §7.

import { ApiError } from "./api";
import { fromBytes, toBytes } from "./base64url";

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

// createPasskey runs navigator.credentials.create and returns the
// credential as JSON for /api/enroll/finish.
export async function createPasskey(opts: CreationOptionsJSON): Promise<unknown> {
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

// passkeyError turns a thrown value into a user-facing message: the
// server's own message for API errors, fixed wording for the browser's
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
        return "The passkey request was cancelled or timed out. Please try again.";
      case "InvalidStateError":
        return "This passkey is already registered.";
    }
    return "Your browser could not use a passkey here. Please try again.";
  }
  return "Something went wrong. Please try again.";
}
