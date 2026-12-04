#!/usr/bin/env bash
# Runs the OpenID conformance suite against a local iam (PRD §9, §11; see the
# oidc-conformance skill): the Config OP plan and oidcc-test-plan as a public
# client with the code flow. Uses the suite's prebuilt images and its Python
# runner; no Java, nothing from Maven.
#
#   test/conformance/run.sh             run both plans, exit with the runner's code
#   test/conformance/run.sh --rerun 2:6 extra runner arguments go before the plans
#
# Needs docker compose, node (web/node_modules with Playwright's Chromium),
# python3, openssl, and localhost.emobix.co.uk + iam.test resolving to
# 127.0.0.1 for this host's tools (the browser maps them itself).
# CONFORMANCE_KEEP=1 leaves the containers running afterwards.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
here=$repo/test/conformance
tag=$(cat "$here/SUITE_VERSION")
run=${XDG_CACHE_HOME:-$HOME/.cache}/iam/conformance-runner/$tag
suite=https://localhost.emobix.co.uk:8443/
issuer=https://iam.test:9443

for host in localhost.emobix.co.uk iam.test; do
  getent hosts "$host" >/dev/null || { echo "$host does not resolve; add '127.0.0.1 $host' to /etc/hosts" >&2; exit 2; }
done

# The runner's Python files and compose file, fetched at the suite's tag,
# plus the rotate-keys hook (runner.patch).
if [ ! -f "$run/.patched" ]; then
  mkdir -p "$run/scripts"
  raw=https://gitlab.com/openid/conformance-suite/-/raw/$tag
  for f in scripts/run-test-plan.py scripts/conformance.py scripts/test_plan_parser.py scripts/requirements.txt docker-compose-prebuilt.yml; do
    curl -fsS -o "$run/$f" "$raw/$f"
  done
  patch -d "$run" -p1 <"$here/runner.patch"
  touch "$run/.patched"
fi
mkdir -p "$run/scripts/certs-keys" # the runner lists it; no client certs here (public clients)
if [ ! -x "$run/venv/bin/python" ]; then
  python3 -m venv "$run/venv"
  "$run/venv/bin/pip" install -q -r "$run/scripts/requirements.txt"
fi

# A throwaway TLS cert (iam and pkceproxy) and master key for this run. The
# containers run as uid 65532, so the files must be world-readable; they
# protect nothing but this run's test database.
secrets=$(mktemp -d)
chmod 755 "$secrets"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=iam.test -addext "subjectAltName=DNS:iam.test,DNS:iam" \
  -keyout "$secrets/key.pem" -out "$secrets/cert.pem" 2>/dev/null
head -c 32 /dev/urandom | base64 >"$secrets/master.key"
chmod 644 "$secrets"/*

export IAM_REPO=$repo IAM_CONFORMANCE_SECRETS=$secrets IMAGE_TAG=$tag
compose=(docker compose -p iam-conformance -f "$run/docker-compose-prebuilt.yml" -f "$here/compose.iam.yml")

driver=
cleanup() {
  if [ -n "$driver" ]; then kill "$driver" 2>/dev/null || true; wait "$driver" 2>/dev/null || true; fi
  if [ "${CONFORMANCE_KEEP:-}" != 1 ]; then
    "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$secrets"
  else
    echo "containers left running; secrets in $secrets" >&2
  fi
}
trap cleanup EXIT

"${compose[@]}" up -d --build --force-recreate
until curl -fsk -o /dev/null "$issuer/readyz" 2>/dev/null; do sleep 1; done
until curl -fsk -o /dev/null "${suite}api/plan?length=1" 2>/dev/null; do sleep 2; done

# The Playwright driver answers the suite's browser steps with a passkey:
# bootstrap enrolls the admin and registers the clients, then it polls.
export CONFORMANCE_SERVER=$suite CONFORMANCE_ISSUER=$issuer
export CONFORMANCE_IAM_CLI="${compose[*]} exec -T iam /iam"
node "$repo/web/e2e/conformance-driver.mjs" bootstrap
node "$repo/web/e2e/conformance-driver.mjs" &
driver=$!

skips=()
[ -f "$here/expected-skips.json" ] && skips=(--expected-skips-file "$here/expected-skips.json")
mkdir -p "$here/out"
cd "$run/scripts"
CONFORMANCE_DEV_MODE=1 CONFORMANCE_ROTATE_KEYS_CMD="${compose[*]} exec -T iam /iam keys rotate" \
  "$run/venv/bin/python" run-test-plan.py --export-dir "$here/out" \
  --expected-failures-file "$here/expected-failures.json" "${skips[@]}" "$@" \
  oidcc-config-certification-test-plan "$here/iam.json" \
  "oidcc-test-plan[client_auth_type=none][response_type=code][response_mode=default][client_registration=static_client]" "$here/iam.json"
