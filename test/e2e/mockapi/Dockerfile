# syntax=docker/dockerfile:1

# Build stage — Go version must match go.mod (currently 1.27)
FROM golang:1.27-alpine AS builder

WORKDIR /build

# Cache module downloads in a separate layer
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Multi-platform support — Docker sets TARGETOS/TARGETARCH automatically
# during buildx multi-platform builds. Declared without defaults: a default
# would override the per-platform values, stamping every variant amd64 (#70).
ARG TARGETOS
ARG TARGETARCH

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags "-s -w" \
    -o /build/mockapi \
    ./test/e2e/mockapi/cmd/mockapi

# The TURN client the systemd suite runs against the bridge's desktop relay
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags "-s -w" \
    -o /build/turnprobe \
    ./test/e2e/turnprobe

# Runtime stage — minimal distroless image (no shell, no package manager)
FROM gcr.io/distroless/static-debian12

COPY --from=builder --chown=65534:65534 /build/mockapi /usr/local/bin/mockapi
# The systemd suite runs it with docker exec <mock container> /turnprobe
COPY --from=builder --chown=65534:65534 /build/turnprobe /turnprobe

# Run as non-root (nobody)
USER 65534:65534

# Mock Central API server port
EXPOSE 8080
# Local endpoint TLS port
EXPOSE 8443
# Control plane API TLS port (-api-tls-addr)
EXPOSE 8444

ENTRYPOINT ["/usr/local/bin/mockapi"]
CMD ["-addr", ":8080"]
