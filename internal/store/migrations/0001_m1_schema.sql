-- M1 schema (PRD §5.1, §5.2, §5.3, §5.6, §5.8, §7). Times are INTEGER unix
-- seconds UTC. STRICT tables so a wrong type is an error, not a coercion.
-- Every child table cascades from users, so deleting a user removes their
-- passkeys, sessions, links and role assignments (PRD §5.1); audit_log has
-- no foreign keys because entries outlive the users they name (PRD §5.8).

-- PRD §5.1: sub is a UUIDv7 (text form), username is unique, immutable,
-- lowercase [a-z0-9._-]{1,64}.
CREATE TABLE users (
	sub         TEXT PRIMARY KEY CHECK (length(sub) = 36),
	username    TEXT NOT NULL UNIQUE
	            CHECK (length(username) BETWEEN 1 AND 64
	                   AND username NOT GLOB '*[^a-z0-9._-]*'),
	status      TEXT NOT NULL CHECK (status IN ('invited', 'active', 'disabled')),
	description TEXT NOT NULL DEFAULT ''
) STRICT;

-- PRD §5.2: discoverable WebAuthn credentials, at most 10 per user (enforced
-- in code). Login needs the public key, the sign counter and the
-- backup-eligible flag (go-webauthn refuses an assertion whose BE flag
-- differs from the stored one). name is the user-editable label (§5.7).
CREATE TABLE passkeys (
	id              INTEGER PRIMARY KEY,
	credential_id   BLOB NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 1 AND 1023),
	user_sub        TEXT NOT NULL REFERENCES users (sub) ON DELETE CASCADE,
	public_key      BLOB NOT NULL,
	sign_count      INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
	backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
	name            TEXT NOT NULL,
	created_at      INTEGER NOT NULL
) STRICT;
CREATE INDEX passkeys_user_sub ON passkeys (user_sub);

-- PRD §5.1, §5.2: enrollment (24 h) and re-enroll (1 h) links. Only the
-- token's SHA-256 is stored (§6). One unused link per user: issuing a new
-- one replaces the row, consuming one deletes it.
CREATE TABLE invites (
	user_sub   TEXT PRIMARY KEY REFERENCES users (sub) ON DELETE CASCADE,
	token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
	kind       TEXT NOT NULL CHECK (kind IN ('enroll', 'reenroll')),
	expires_at INTEGER NOT NULL
) STRICT;

-- PRD §5.3: server-side sessions keyed by the SHA-256 of the cookie value.
CREATE TABLE sessions (
	id_hash     BLOB PRIMARY KEY CHECK (length(id_hash) = 32),
	user_sub    TEXT NOT NULL REFERENCES users (sub) ON DELETE CASCADE,
	auth_time   INTEGER NOT NULL,
	last_active INTEGER NOT NULL,
	created_at  INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_user_sub ON sessions (user_sub);

-- PRD §5.1, §5.4: public clients with an admin-chosen, immutable client_id.
-- Redirect URIs come with M2 (redirect_uris table).
CREATE TABLE clients (
	client_id TEXT PRIMARY KEY CHECK (length(client_id) >= 1)
) STRICT;

-- PRD §5.1, §5.6: flat named roles, each belonging to one client. The
-- surrogate id lets a role be renamed without touching assignments.
CREATE TABLE roles (
	id        INTEGER PRIMARY KEY,
	client_id TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
	name      TEXT NOT NULL CHECK (length(name) >= 1),
	UNIQUE (client_id, name)
) STRICT;

CREATE TABLE user_roles (
	user_sub TEXT NOT NULL REFERENCES users (sub) ON DELETE CASCADE,
	role_id  INTEGER NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
	PRIMARY KEY (user_sub, role_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX user_roles_role_id ON user_roles (role_id);

-- PRD §5.8: HMAC-chained audit log. actor is a sub, 'cli' or 'system';
-- target, client_ip and details are '' when not applicable, never NULL, so
-- the hashed encoding has one form per entry.
CREATE TABLE audit_log (
	seq       INTEGER PRIMARY KEY,
	time      INTEGER NOT NULL,
	actor     TEXT NOT NULL,
	action    TEXT NOT NULL,
	target    TEXT NOT NULL,
	client_ip TEXT NOT NULL,
	details   TEXT NOT NULL,
	prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
	hash      BLOB NOT NULL CHECK (length(hash) = 32)
) STRICT;

-- PRD §5.1: the built-in client iam and its admin role. Code refuses to
-- delete or rename them.
INSERT INTO clients (client_id) VALUES ('iam');
INSERT INTO roles (client_id, name) VALUES ('iam', 'admin');
