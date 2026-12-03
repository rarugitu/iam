---
name: iam-release
description: Build, verify and package iam for release - embedded web build, static Go binary, distroless image, Helm chart for Kubernetes - and check the PRD footprint, performance and supply-chain gates (binary < 20 MB, idle RAM < 30 MB, startup < 1 s, login bundle < 200 KB gz, p95 /token < 50 ms, govulncheck, npm audit, exactly 3 Go modules). Use when changing the build, Dockerfile, deploy/ chart, runbooks or CI, before tagging a release, and when a footprint or vulnerability gate fails.
---

# iam release and footprint gates

Targets come from PRD §6–§9 and §11. Each gate below is a CI step, and footprint gates run from M1 (§9). A release needs all of them green. Commands run from the repo root.

## 1. Pinned inputs

- `go.mod` pins the exact Go 1.27.x patch, and `go mod verify` passes.
- `web/package.json` uses exact versions, with `package-lock.json` committed. CI runs `npm ci`.
- The Dockerfile pins base images **by digest**. Get one with `docker buildx imagetools inspect <image>:<tag>`.
- Tools are pinned: `govulncheck@v1.10.0` (bump deliberately). The chart targets Helm 4.

## 2. Build

```bash
npm --prefix web ci && npm --prefix web run build             # -> web/dist, embedded by web/embed.go (//go:embed all:dist)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/iam ./cmd/iam
```

`all:` is required because Vite can emit `_`-prefixed chunks, which a plain embed pattern skips.

## 3. Footprint and performance gates (PRD §9)

| Gate | Target | Check |
|---|---|---|
| Binary size | < 20 MiB (tight: modernc SQLite + go-webauthn) | `test $(stat -c %s bin/iam) -lt $((20*1024*1024))` |
| Login bundle | < 200 KB gz | sum below |
| Startup | < 1 s to `/readyz` = 200 | script below |
| Idle RAM | < 30 MB RSS | script below |
| p95 `/token` | < 50 ms at 2 vCPU | benchmark below |

**Login bundle.** The login route is in the entry chunk, and Vite lists the entry's static imports as `modulepreload` links in `index.html`. Sum everything `index.html` references:
```bash
cd web/dist && grep -oE '(src|href)="/assets/[^"]+\.(js|css)"' index.html | cut -d'"' -f2 | sed 's#^/##' \
  | xargs -I{} sh -c 'gzip -9c "{}" | wc -c' | awk '{t+=$1} END {printf "login path %.1f KB gz\n", t/1024; exit (t > 200*1024)}'
```
If it fails: admin routes must be `React.lazy`, and the QR encoder must load only with them.

**Startup and idle RAM** (Linux; built binary). Use the throwaway TLS cert and master-key file from the `passkey-e2e` skill. Measure twice: on an empty DB (first-run RSA-2048 key generation included) and on a DB seeded with 3,000 users and a year of audit entries (§9 scale and audit volume).
```bash
t0=$(date +%s%N); bin/iam serve & pid=$!
until curl -ksf "$IAM_ISSUER/readyz" >/dev/null; do sleep 0.02; done
echo "startup $(( ($(date +%s%N) - t0) / 1000000 )) ms"
sleep 10; grep VmRSS /proc/$pid/status; kill $pid
```

**p95 `/token`.** `BenchmarkTokenExchange` in `internal/oidc` performs full exchanges: real SQLite, PKCE check, RS256 signing of both tokens. It reports `b.ReportMetric(p95ms, "p95-ms")`:
```bash
GOMAXPROCS=2 go test -run '^$' -bench BenchmarkTokenExchange -benchtime 2000x ./internal/oidc
```

## 4. Supply chain (PRD §6, §7)

```bash
go mod verify
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
npm --prefix web audit --audit-level=high
go list -m -f '{{if and (not .Main) (not .Indirect)}}{{.Path}}{{end}}' all   # exactly the 3 allowed modules
```

A govulncheck finding in reachable code blocks the release. Upgrade the module rather than suppressing the finding. Also compare `web/package.json` against the npm allowlist in `iam-conventions`.

## 5. Image

The `Dockerfile` is multi-stage: node (web build) → Go (static binary) → `gcr.io/distroless/static-debian13:nonroot@sha256:…`.
- The final stage holds only `/iam`. Use `USER 65532:65532`, `ENTRYPOINT ["/iam", "serve"]`, `EXPOSE 8443`.
- The root filesystem is read-only and there is no temp dir; SQLite uses `temp_store=MEMORY` (§7). There is no shell, so probes are HTTP and the CLI runs via `kubectl exec … /iam <cmd>`.
- Check with `docker build -t iam:dev . && docker image inspect iam:dev --format '{{.Size}}'` (expect roughly binary + 2 MiB).

## 6. Helm chart (`deploy/helm/iam`, PRD §8)

- **StatefulSet** with `replicas: 1` **hard-coded, not a value**.
  - Volume: a `ReadWriteOnce` PVC from `volumeClaimTemplates` on block storage, never NFS (SQLite WAL is unsafe there). Size it for the audit volume: about 0.5–1 GB per year at 3,000 users.
  - Env is exactly the §8 set. `IAM_MASTER_KEY_FILE` points at the master-key Secret, mounted as a file.
  - Shutdown: `terminationGracePeriodSeconds` covers the in-flight drain on SIGTERM.
- **cert-manager `Certificate`** for the issuer host. Its Secret is mounted read-only, and iam reloads it by **polling** the files, since Kubernetes swaps a `..data` symlink.
- **Service** `type: ClusterIP` on 8443, plus a Traefik **`IngressRouteTCP`** (`HostSNI(<issuer host>)`, `tls.passthrough: true`) on Traefik's `websecure` entrypoint. iam terminates TLS itself. There is no Ingress resource and no PROXY protocol, so iam sees Traefik's address (no rate limiting, §6). The chart needs Traefik's CRDs (`traefik.io/v1alpha1`).
- **Probes:** `scheme: HTTPS`, liveness `/healthz`, readiness `/readyz` (DB writable, active key loaded).
- **securityContext:** `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, drop `ALL`, `seccompProfile: RuntimeDefault`.
- **Backup CronJob**, daily:
  - Runs `/iam backup <file>` (`VACUUM INTO`) with pod affinity to iam's node, because the RWO volume attaches to one node.
  - Writes to a separate backup PVC on encrypted storage and keeps 14 copies.
  - **Open item:** the distroless image has no shell, so `iam backup <file>` alone can't date-stamp files or prune to 14. Decide at M4: either `iam backup` takes a directory and keeps 14 (PRD change), or the CronJob adds a minimal shell container just for naming and pruning.
- Values stay minimal: image digest, issuer host, Traefik entrypoint name, master-key Secret name, storage class and size (DB and backup), cert-manager `issuerRef`, backup schedule.
- Install notes must state that root of trust is `pods/exec` in the namespace plus PVC and Secret access, and that namespace RBAC restricts both (§5.2).

Check:
```bash
helm lint deploy/helm/iam
helm template iam deploy/helm/iam | kubeconform -strict -summary -ignore-missing-schemas   # if installed; skips cert-manager/Traefik CRDs
helm template iam deploy/helm/iam | grep -q '^  replicas: 1$'
```

## 7. Runbooks (rehearsed before 1.0, PRD §8)

- **Restore:**
  1. `kubectl scale sts/iam --replicas=0`.
  2. Replace the DB file on the PVC and delete its `-wal` and `-shm` files.
  3. Scale back to 1.
  4. Verify `/readyz`, a login, and audit chain verification.
- **Node failure:** if the node is not declared dead, force-delete the pod (`kubectl delete pod iam-0 --force --grace-period=0`) after confirming the node is really gone. Target: recovery ≤ 15 min.
- **Lost master key:** `iam keys rotate --emergency`. Tokens in flight become invalid, and earlier audit entries can no longer be verified.

## 8. Release checklist

1. All sections above are green in CI on the release commit.
2. `go test ./...`, `passkey-e2e` and `oidc-conformance` pass (no unexpected failures or warnings, §11).
3. `/security-review` has been run on changes since the last release.
4. The restore drill has been done at least once (required before 1.0).
5. Tag `vX.Y.Z`, push the image by digest, and record the digest in the chart's `values.yaml`.
