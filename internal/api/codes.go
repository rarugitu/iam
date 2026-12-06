package api

// Error codes (LANG §5.4). Every /api/* error response is
// {"error": "<code>"}: a stable code, never a sentence, so the UI holds
// all text, in every language it speaks (web/src/errors.ts). Each code
// keeps the status its sentence had. Internals never reach the response.
// codes_test.go fails if the UI has no text for one of these.
const (
	// Signing in and sessions.
	codeSignIn        = "sign_in"
	codeLoginRejected = "login_rejected" // an unknown passkey and one that fails verification alike
	codeNotActive     = "not_active"

	// Enrollment and passkey ceremonies. Every link problem gets one code,
	// so the page can't tell an expired link from an unknown one.
	codeInvalidLink          = "invalid_link"
	codeStartAgain           = "start_again"
	codeBusy                 = "busy" // start_again for a ceremony a flood pushed out (authn.ErrCeremonyDropped)
	codeRegistrationRejected = "registration_rejected"
	codePasskeyExists        = "passkey_exists"

	// My passkeys.
	codeTooManyPasskeys    = "too_many_passkeys"
	codeLastPasskey        = "last_passkey"
	codeInvalidPasskeyName = "invalid_passkey_name"

	// Admin.
	codeNotAdmin        = "not_admin"
	codeNotFound        = "not_found"
	codeInvalidUsername = "invalid_username"
	codeUsernameTaken   = "username_taken"
	codeWrongStatus     = "wrong_status"
	codeLastAdmin       = "last_admin"
	codeLinkDisabled    = "link_disabled"
	codeOnlyPasskey     = "only_passkey"
	codeExists          = "exists"
	codeBuiltIn         = "built_in"
	codeInvalidClientID = "invalid_client_id"
	codeInvalidRoleName = "invalid_role_name"
	codeInvalidURI      = "invalid_uri"
	codeInvalidBefore   = "invalid_before"

	// Any handler.
	codeInternal             = "internal"
	codeUnsupportedMediaType = "unsupported_media_type"
	codeBodyTooLarge         = "body_too_large"
	codeInvalidBody          = "invalid_body"
)
