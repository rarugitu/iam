---
name: iam-release
description: Build, verify and package iam for release - embedded web build, static Go binary, distroless image, Helm chart for Kubernetes - and check the PRD footprint, performance and supply-chain gates (binary < 20 MB, idle RAM < 30 MB, startup < 1 s, login bundle < 200 KB gz, p95 /token < 50 ms, govulncheck, npm audit). Use when changing the build, Dockerfile, deploy/ chart or CI, before tagging a release, and when a footprint or vulnerability gate fails.
---

# iam release and footprint gates

Targets come from PRD §8, §9 and §11. Each gate below is a CI step; a release needs all of them green. Commands run from the repo root.

## 1. Pinned inputs

- `go.mod` has an exact `go` line (1.27.x at time of writing), and `go mod verify` passes.
- `web/package.json` uses exact versions (no `^`/`~`), with `package-lock.json` committed. Use `npm ci`, never `npm install`, in CI.
- The Dockerfile pins base images **by digest**. Get one with `docker buildx imagetools inspect <image>:<tag>`.
- Tools are pinned too: `govulncheck@v1.10.0` (bump deliberately). The chart targets Helm 4.

## 2. Build

```bash
npm --prefix web ci && npm --prefix web run build             # -> web/dist, embedded by web/embed.go (//go:embed all:dist)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/iam ./cmd/iam
```

`all:` is required because the embed directive otherwise skips files starting with `_` or `.`, and Vite can emit `_`-prefixed chunks.

## 3. Footprint gates (PRD §9)

| Gate | Target | Check |
|---|---|---|
| Binary size | < 20 MiB | `test $(stat -c %s bin/iam) -lt $((20*1024*1024))` |
| Login bundle | < 200 KB gz | sum below |
| Startup | < 1 s to `/readyz` = 200 | script below |
| Idle RAM | < 30 MB RSS | script below |
| p95 `/token` | < 50 ms at 2 vCPU | benchmark below |

**Login bundle.** The login route is in the entry chunk, and Vite lists the entry's static imports as `modulepreload` links in `index.html`. So the login path is everything `index.html` references:
```bash
cd web/dist && grep -oE '(src|href)="/assets/[^"]+\.(js|css)"' index.html | cut -d'"' -f2 | sed 's#^/##' \
  | xargs -I{} sh -c 'gzip -9c "{}" | wc -c' | awk '{t+=$1} END {printf "login path %.1f KB gz\n", t/1024; exit (t > 200*1024)}'
```
If it fails, check that admin routes are `React.lazy` and that no dependency leaked into the entry.

**Startup and idle RAM** (Linux; built binary, not `go run`). Use the throwaway TLS cert and env from the `passkey-e2e` skill, with a fresh DB:
```bash
t0=$(date +%s%N); bin/iam serve & pid=$!
until curl -ksf "$IAM_ISSUER/readyz" >/dev/null; do sleep 0.02; done
echo "startup $(( ($(date +%s%N) - t0) / 1000000 )) ms"
sleep 10; grep VmRSS /proc/$pid/status; kill $pid
```
Startup includes migrations and first-run key generation on an empty DB. Measure both an empty DB and a DB seeded with ~10k users (PRD §9 scale).

**p95 `/token`.** `BenchmarkTokenExchange` in `internal/oidc` performs full code exchanges (real SQLite in a temp dir, PKCE check, EdDSA signing) and reports `b.ReportMetric(p95ms, "p95-ms")`:
```bash
GOMAXPROCS=2 go test -run '^$' -bench BenchmarkTokenExchange -benchtime 2000x ./internal/oidc
```

## 4. Supply chain (PRD §6)

```bash
go mod verify
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
npm --prefix web audit --audit-level=high
go list -m -f '{{if and (not .Main) (not .Indirect)}}{{.Path}}{{end}}' all   # ≤ 4 lines; must match iam-conventions
```

A govulncheck finding in reachable code blocks the release. Fix it by upgrading the module, not by suppressing it.

## 5. Image

Multi-stage `Dockerfile`: node stage (web build) → Go stage (static binary) → `gcr.io/distroless/static-debian13:nonroot@sha256:…`.

- Copy only `/iam` into the final stage. `USER 65532:65532`, `ENTRYPOINT ["/iam", "serve"]`, `EXPOSE 8443`.
- The image has no shell, so probes and backups use the binary itself or HTTP.
- Check: `docker build -t iam:dev . && docker image inspect iam:dev --format '{{.Size}}'`. Expect roughly binary size + 2 MiB.

## 6. Kubernetes chart (`deploy/helm/iam`, PRD §8)

Required objects:
- **StatefulSet** with `replicas: 1` **hard-coded, not a value** (single SQLite writer). Use `volumeClaimTemplates` for the DB at `/data`. Env is exactly the PRD §8 set.
- **cert-manager `Certificate`** for the issuer host. Its Secret is mounted read-only; iam reloads it on change.
- **Secret reference** for `IAM_MASTER_KEY`. The chart takes the *name* of an existing Secret and never templates the key itself.
- **Service** on 8443, and **Ingress/route with TLS passthrough or re-encryption to the pod**. iam terminates TLS itself, so never route plain HTTP to the pod.
- **Probes:** `scheme: HTTPS`, liveness `/healthz`, readiness `/readyz`.
- **securityContext:** `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, drop `ALL`, `seccompProfile: RuntimeDefault`.
- **Backup CronJob:** runs `/iam backup <file>` with the DB volume mounted (the RWO PVC needs pod affinity to the iam pod's node) and writes to a separate backup volume. The master key is backed up separately, outside the cluster.
- Values are minimal: image, issuer host, master-key Secret name, storage class/size, cert-manager issuerRef, backup schedule. Add nothing else without a requirement.

Check:
```bash
helm lint deploy/helm/iam
helm template iam deploy/helm/iam | kubeconform -strict -summary -ignore-missing-schemas   # if kubeconform is installed
helm template iam deploy/helm/iam | grep -q '^  replicas: 1$'
```

Open item to settle at M4: backup destination and retention. PRD §8 does not specify them, and `iam backup <file>` overwrites a fixed name each run.

## 7. Release checklist

1. All sections above are green in CI on the release commit.
2. `go test ./...`, `passkey-e2e` and `oidc-conformance` pass.
3. `/security-review` has been run on changes since the last release.
4. Tag `vX.Y.Z`, push the image by digest, and record the digest in the chart's `values.yaml`.
