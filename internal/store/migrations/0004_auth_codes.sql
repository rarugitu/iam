-- M2 authorization codes (PRD §5.4, §5.5, §6, §7). /authorize stores one
-- row per issued code; /token consumes it atomically (DELETE … RETURNING).
-- Only the SHA-256 of the code is stored (§6). A code lives 60 s and is
-- single use; expired rows are swept when the next code is issued.
-- redirect_uri is the exact string the request sent (with its port, for a
-- loopback URI), since /token must receive the same one. scope is the
-- granted scope; nonce is '' when the request had none. Deleting the
-- client or the user drops their codes.
CREATE TABLE auth_codes (
	code_hash      BLOB PRIMARY KEY CHECK (length(code_hash) = 32),
	client_id      TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
	redirect_uri   TEXT NOT NULL,
	user_sub       TEXT NOT NULL REFERENCES users (sub) ON DELETE CASCADE,
	scope          TEXT NOT NULL,
	nonce          TEXT NOT NULL,
	code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
	auth_time      INTEGER NOT NULL,
	expires_at     INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
