# iam

A small, passkey-only OAuth2 / OpenID Connect provider for first-party apps. Users sign in only with passkeys: no passwords, no email, no public signup. It is one static Go binary that embeds its React UI and keeps all state in one SQLite file.

- **For apps:** the authorization code flow with PKCE (S256), public clients, RS256-signed ID and access tokens (10 min) carrying a per-client `roles` claim, discovery, JWKS, userinfo, `prompt=none` silent renewal and RP-initiated logout. No refresh tokens, client secrets or consent screen.
- **For users:** open iam's address to manage your passkeys (add, rename, remove) and sign out of iam. The signed-in pages share a top bar (My passkeys, Admin for admins, Sign out). Every page works on a phone from 320 px wide, follows the system's light or dark theme, and is in English or Polish, whichever the browser prefers (English for any other language).
- **For admins:** a web UI to invite users (enrollment link and QR), manage clients, redirect URIs, roles and assignments, and read the hash-chained audit log. A CLI for the first admin, recovery, backups and key rotation.
- **For operators:** a Helm chart running a single replica with SQLite on a PVC, TLS terminated by iam with a cert-manager certificate behind Traefik TLS passthrough, and a daily backup CronJob.

The specification, and the source of truth, is [prd/prd-iam.md](prd/prd-iam.md), with [prd/prd-navigation.md](prd/prd-navigation.md) for the navigation and phone layouts added in v0.2.0 and [prd/prd-lang.md](prd/prd-lang.md) for the English and Polish interface added in v0.3.0.

## Documentation

- [Integrating an app](docs/integration.md): discovery, client registration, PKCE, token checks, silent renewal, logout, a Go example.
- [Operations runbooks](docs/runbooks.md): install on Kubernetes, upgrade, backups, restore, node failure, lost master key, admin recovery, a user's lost device.

## Quick start (local)

Build the UI, then the binary that embeds it (Node 24 and Go 1.27):

```bash
npm --prefix web ci && npm --prefix web run build
CGO_ENABLED=0 go build -o bin/iam ./cmd/iam
```

iam is configured with six environment variables only. Passkeys need HTTPS and the issuer host is the passkey RP ID, so use a host name (not an IP address) that your browser trusts a certificate for; `localhost` works for a local try-out:

```bash
mkdir -p dev && cd dev
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout key.pem -out cert.pem
(umask 077; head -c 32 /dev/urandom | base64 > master.key)

export IAM_ISSUER=https://localhost:8443  # https://<host>[:port], no path; permanent in production
export IAM_LISTEN=127.0.0.1:8443
export IAM_DB=$PWD/iam.db
export IAM_MASTER_KEY_FILE=$PWD/master.key  # encrypts signing keys, keys the audit HMAC
export IAM_TLS_CERT=$PWD/cert.pem IAM_TLS_KEY=$PWD/key.pem

../bin/iam admin create alice   # prints a one-time enrollment link, valid 24 h
../bin/iam serve
```

Open the enrollment link in a browser, accept the self-signed certificate, and create a passkey. You are now signed in as an admin at `https://localhost:8443/admin`. Register a client there and follow [the integration guide](docs/integration.md).

## CLI

```
iam serve                       run the server
iam admin create <username>     create an admin and print an enrollment link
iam admin reenroll <username>   print a re-enroll link (1 h); using it replaces all passkeys
iam backup <file|dir>           consistent copy of the database while the server runs;
                                a directory gets iam-<UTC date>.db, and the newest 14 are kept
iam keys rotate [--emergency]   start a key rotation; --emergency replaces all keys at once
```

Commands run against the live database next to the server (on Kubernetes, `kubectl exec`) and are audited.

## Development

```bash
go vet ./... && go test ./...
npm --prefix web run build
```

Browser tests use Playwright with a virtual authenticator (`web/e2e`); the OpenID conformance suite runs with `test/conformance/run.sh`. `PLAN.md`, `PROGRESS.md` and `BLOCKED.md` track the build.
