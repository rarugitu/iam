# iam image (PRD §8): node builds the UI, Go builds one static binary that
# embeds it, and the final stage is distroless static, non-root, with only
# /iam. Base images are pinned by multi-arch index digest; bump them
# deliberately (`docker buildx imagetools inspect <image>:<tag>`).
#
#   docker build -t iam:dev .
#
# Configuration is the PRD §8 env vars only (IAM_ISSUER, IAM_DB, IAM_LISTEN,
# IAM_MASTER_KEY_FILE, IAM_TLS_CERT, IAM_TLS_KEY); the image sets none of
# them. The root filesystem can be read-only: SQLite uses temp_store=MEMORY
# and the DB lives on a mounted volume.

# The build stages run on the builder's platform and cross-compile, so a
# multi-platform build never runs node or the Go compiler under emulation.
FROM --platform=$BUILDPLATFORM node:24@sha256:cc20f01f0ea153efb1ec65804424f45637920784bba93874171d228c386fcb5f AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
# No install scripts: a package only has to be in the lockfile to run one.
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS go
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/embed.go web/
COPY --from=web /src/web/dist/ web/dist/
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/iam ./cmd/iam

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=go /out/iam /iam
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/iam", "serve"]
