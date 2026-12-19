# Base images are pinned to multi-arch index digests (tag kept for readability).
# To update, resolve the new index digest (e.g. `docker buildx imagetools inspect <image:tag>`).
# The builder tag names the exact Go release (golang:X.Y.Z-alpineA.B): the
# container workflow checks that the built binary reports that version. Keep
# website/scripts/build-wasm.sh's GO_VERSION on the same release.

# Stage 1: Build
# The builder runs on the build host's platform and cross-compiles for the
# target (TARGETOS/TARGETARCH from buildx), so multi-arch builds need no
# emulation; the runtime stage only copies files. Requires BuildKit (the
# default `docker build` since Docker 23; Render builds with BuildKit).
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /gosqlx-mcp ./cmd/gosqlx-mcp

# Stage 2: Runtime
FROM gcr.io/distroless/static:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3
COPY --from=builder /gosqlx-mcp /gosqlx-mcp
USER nonroot:nonroot
EXPOSE 8080
# The distroless runtime has no shell, curl, or wget, and the gosqlx-mcp binary
# has no self-probe flag, so an in-image exec-form HEALTHCHECK is not possible.
# Liveness is checked by the orchestrator (e.g. Kubernetes/Render/Fly HTTP probe)
# against GET /health on port 8080 instead.
# Inside a container the server must listen on all interfaces to be reachable
# through a published port; which host interface that port is exposed on is
# decided by `docker run -p` (use -p 127.0.0.1:8080:8080 to keep it local).
ENV GOSQLX_MCP_HOST=0.0.0.0
# The server's garbage-collector default, stated here so `docker inspect` shows
# it (gosqlx-mcp applies the same value itself when GOGC is unset). Override it
# with -e GOGC=... ; set GOMEMLIMIT to cap the heap, or leave it unset and the
# server uses 85% of the cgroup v2 memory limit (see cmd/gosqlx-mcp/main.go).
ENV GOGC=400
# The MCP Registry verifies that an OCI package belongs to the server it is
# listed under by this label; it must equal "name" in server.json.
LABEL io.modelcontextprotocol.server.name="io.github.ajitpratap0/gosqlx"
HEALTHCHECK NONE
ENTRYPOINT ["/gosqlx-mcp"]
