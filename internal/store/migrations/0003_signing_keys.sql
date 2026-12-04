-- M2 signing keys (PRD §5.5, §6, §7). RSA-2048 keys for RS256. A key's
-- state follows from signs_from and the clock, so signing switches to a new
-- key at exactly signs_from without a writer having to run then:
--   next:    signs_from is in the future (published, not signing)
--   active:  the key with the latest signs_from not in the future
--   retired: an older key (published, not signing)
--   deleted: the row is gone (iam deletes a retired key 24 h after its
--            successor started signing)
-- kid is the RFC 7638 JWK thumbprint (base64url SHA-256, 43 characters) of
-- the public key, so kids are distinct. public_key is PKIX DER, kept in
-- clear so /jwks.json needs no decryption. private_key is PKCS#8 DER
-- sealed with AES-256-GCM under a key derived from IAM_MASTER_KEY:
-- 12-byte nonce || ciphertext || tag, with the kid as additional data.
-- signs_from is unique so exactly one key is active at any time.
CREATE TABLE signing_keys (
	kid         TEXT PRIMARY KEY CHECK (length(kid) = 43),
	public_key  BLOB NOT NULL,
	private_key BLOB NOT NULL,
	created_at  INTEGER NOT NULL,
	signs_from  INTEGER NOT NULL UNIQUE,
	CHECK (signs_from >= created_at)
) STRICT, WITHOUT ROWID;
