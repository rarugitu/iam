-- M2 redirect URIs (PRD §5.3, §5.4, §5.7, §7). A client registers login
-- redirect URIs (for /authorize) and post-logout redirect URIs (for
-- /logout) separately; both are compared by exact string match, apart from
-- the loopback any-port rule for login URIs (RFC 8252 §7.3), so the URI is
-- stored exactly as the admin entered it. Deleting a client removes its
-- URIs.
CREATE TABLE redirect_uris (
	client_id TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
	kind      TEXT NOT NULL CHECK (kind IN ('login', 'post_logout')),
	uri       TEXT NOT NULL CHECK (length(uri) BETWEEN 1 AND 2048),
	PRIMARY KEY (client_id, kind, uri)
) STRICT, WITHOUT ROWID;
