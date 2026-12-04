#!/usr/bin/env bash
# Image smoke test (PRD §8: distroless static, non-root, read-only root
# filesystem). Run from anywhere with docker, after building the image:
#
#   docker buildx build --load -t iam:ci .
#   test/image/smoke.sh iam:ci
#
# The image's own ENTRYPOINT and USER must be what the chart relies on (the
# StatefulSet sets no command): `/iam serve` as 65532:65532, and `serve`
# from that entrypoint must start and stop at the missing config. Then it
# runs the image the way the chart's backup CronJob does: user 65532, a
# read-only root filesystem, no capabilities, no network, the DB and the
# backup on separate mounted volumes and the master key as a read-only
# file. First `iam admin create` makes a real DB on the data volume, then
# `iam backup /backup` copies it to the backup volume as the CronJob does
# (one dated copy), and a second `iam backup` opens that copy as its DB;
# all three must exit 0. A non-static binary or a write outside the
# volumes fails here.
#
# The master key is a throwaway made here, and the enrollment link that
# `admin create` prints is discarded: neither reaches the log.
set -euo pipefail

image=${1:?usage: test/image/smoke.sh <image>}

dir=$(mktemp -d)
# The container's files belong to 65532, but they sit in directories this
# user owns, so this user can delete them.
trap 'rm -rf "$dir"' EXIT

mkdir "$dir/data" "$dir/backup"
chmod 0777 "$dir/data" "$dir/backup"
head -c 32 /dev/urandom | base64 >"$dir/master.key"
chmod 0644 "$dir/master.key"

iam() {
	docker run --rm \
		--read-only --user 65532:65532 \
		--cap-drop ALL --security-opt no-new-privileges \
		--network none \
		-v "$dir/data:/data" \
		-v "$dir/backup:/backup" \
		-v "$dir/master.key:/etc/iam/master-key/master-key:ro" \
		-e IAM_ISSUER=https://iam.test \
		-e IAM_DB="${smoke_db:-/data/iam.db}" \
		-e IAM_MASTER_KEY_FILE=/etc/iam/master-key/master-key \
		--entrypoint /iam "$image" "$@"
}

config=$(docker image inspect --format '{{json .Config.Entrypoint}} {{.Config.User}}' "$image")
if [ "$config" != '["/iam","serve"] 65532:65532' ]; then
	echo "smoke: entrypoint and user are $config, want [\"/iam\",\"serve\"] 65532:65532" >&2
	exit 1
fi
# The image's default command with no env: serve must refuse to start.
out=$(docker run --rm --read-only --network none "$image" 2>&1) && {
	echo "smoke: serve started without IAM_ISSUER" >&2
	exit 1
}
if [[ $out != *"iam serve: IAM_ISSUER"* ]]; then
	echo "smoke: unexpected serve output: $out" >&2
	exit 1
fi
echo "entrypoint and user: ok"

# stdout carries the enrollment link (a bearer token): keep it out of logs.
iam admin create smoke >/dev/null
echo "admin create: ok"

# The CronJob's directory form: one iam-<UTC date>.db in /backup.
iam backup /backup
copies=("$dir"/backup/iam-????-??-??.db)
if [ "${#copies[@]}" -ne 1 ] || [ ! -s "${copies[0]}" ]; then
	echo "smoke: backup dir holds ${copies[*]}, want one iam-<date>.db" >&2
	exit 1
fi
copy=/backup/$(basename "${copies[0]}")
# The copy belongs to 65532 with mode 0600, so check it from the image:
# opening it as the DB and backing it up again must work too.
smoke_db=$copy iam backup /data/check.db
echo "image smoke test passed: $image"
