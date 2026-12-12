# pkceproxy image for the conformance harness (PRD §9, oidc-conformance
# skill). Test tool only: never part of the iam image. Build context is the
# repo root (compose.iam.yml); Dockerfile.dockerignore next to this file
# limits it to go.mod and this package. The package is stdlib-only, so no
# modules are downloaded. Base images match the repo Dockerfile's digests.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS go
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=off
WORKDIR /src
COPY go.mod go.sum ./
COPY test/conformance/pkceproxy/ test/conformance/pkceproxy/
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/pkceproxy ./test/conformance/pkceproxy

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=go /out/pkceproxy /pkceproxy
USER 65532:65532
EXPOSE 9443
ENTRYPOINT ["/pkceproxy"]
