#!/usr/bin/env bash
# Footprint gates (PRD §9), run in CI and locally from the repo root after
# the web build and the static binary build (iam-release skill):
#
#   npm --prefix web run build
#   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/iam ./cmd/iam
#   test/footprint/footprint.sh [bin/iam]
#
# Gates: binary < 20 MiB, login bundle < 200 KB gz, startup to /readyz = 200
# < 1 s and idle RSS < 30 MB, the last two on an empty DB and on one seeded
# to the §9 scale (3,000 users, a year of audit entries), and p95 /token
# < 50 ms on 2 vCPU on a copy of the seeded DB (BenchmarkTokenExchange with
# BENCH_SEED_DB; CI also runs it on an empty DB). Linux only
# (/proc). The server gets only the PRD §8 env vars and a throwaway cert and
# master key; nothing here is a test hook in the binary.
set -euo pipefail

bin=$(realpath "${1:-bin/iam}")
port=18443 # not the E2E port, so both can run on one machine
fail=0

gate() { # name, value, limit, unit
	if [ "$2" -lt "$3" ]; then
		printf 'ok    %-28s %10s %s (limit < %s)\n' "$1" "$2" "$4" "$3"
	else
		printf 'FAIL  %-28s %10s %s (limit < %s)\n' "$1" "$2" "$4" "$3"
		fail=1
	fi
}

gate "binary size" "$(stat -c %s "$bin")" $((20 * 1024 * 1024)) bytes

# The login route is the entry chunk; index.html lists it and its static
# imports (modulepreload) and the CSS. Lazy admin chunks are not counted.
bundle=0
for f in $(grep -oE '(src|href)="/assets/[^"]+\.(js|css)"' web/dist/index.html | cut -d'"' -f2); do
	bundle=$((bundle + $(gzip -9c "web/dist$f" | wc -c)))
done
if [ "$bundle" -eq 0 ]; then
	echo "FAIL  no assets referenced by web/dist/index.html (run npm --prefix web run build)"
	exit 1
fi
gate "login bundle (gzip -9)" "$bundle" $((200 * 1000)) bytes

dir=$(mktemp -d)
pid=
cleanup() {
	if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
	rm -rf "$dir"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
	-subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
	-keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
(umask 077 && head -c 32 /dev/urandom | base64 >"$dir/master.key")
export IAM_ISSUER="https://localhost:$port" IAM_LISTEN="127.0.0.1:$port" \
	IAM_DB="$dir/iam.db" IAM_MASTER_KEY_FILE="$dir/master.key" \
	IAM_TLS_CERT="$dir/cert.pem" IAM_TLS_KEY="$dir/key.pem"
get() { curl -ksf -o /dev/null --resolve "localhost:$port:127.0.0.1" "$IAM_ISSUER$1"; }

measure() { # label
	local t0 ms rss
	t0=$(date +%s%N)
	"$bin" serve 2>"$dir/serve.log" &
	pid=$!
	until get /readyz; do
		if ! kill -0 "$pid" 2>/dev/null || [ $(($(date +%s%N) - t0)) -gt 10000000000 ]; then
			echo "FAIL  $1: iam did not become ready; its log:"
			cat "$dir/serve.log"
			exit 1
		fi
		sleep 0.01
	done
	ms=$((($(date +%s%N) - t0) / 1000000))
	get /login # serve the UI once, as a real idle server has
	sleep 10
	rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status") # KiB
	kill -TERM "$pid"
	wait "$pid" || true
	pid=
	gate "startup, $1" "$ms" 1000 ms
	gate "idle RSS, $1" "$((rss * 1024))" $((30 * 1000 * 1000)) bytes
}

measure "empty DB"

# PRD §9: 3,000 users; 1–2 M audit entries per year.
go run ./test/footprint/seed
echo "seeded DB: $(stat -c %s "$IAM_DB") bytes"

# The benchmark copies the seeded file (the empty-DB run above left its
# signing keys in it, sealed with this run's master key: the copy drops
# them and makes test keys). It fails itself at p95 >= 50 ms; its result
# line has p50, p95 and the number of users it exchanged codes for.
if out=$(BENCH_SEED_DB="$IAM_DB" GOMAXPROCS=2 go test -run '^$' \
	-bench BenchmarkTokenExchange -benchtime 2000x ./internal/oidc 2>&1); then
	line=$(grep -E '^BenchmarkTokenExchange' <<<"$out")
	printf 'ok    %-28s %10s ms (limit < 50, %s users, p50 %s ms)\n' "p95 /token, seeded DB" \
		"$(grep -oE '[0-9.]+ p95-ms' <<<"$line" | cut -d' ' -f1)" \
		"$(grep -oE '[0-9]+ users' <<<"$line" | cut -d' ' -f1)" \
		"$(grep -oE '[0-9.]+ p50-ms' <<<"$line" | cut -d' ' -f1)"
else
	echo "FAIL  p95 /token, seeded DB; benchmark output:"
	grep -vE '"msg":"audit"' <<<"$out" | tail -20
	fail=1
fi

measure "seeded DB"

exit "$fail"
