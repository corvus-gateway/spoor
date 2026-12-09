# spoor as a container: scans the host read-only, nothing is installed on it.
#
#   docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
#   docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc /proc --json
#
# -v /:/host:ro    the host's file system, read-only (spoor scan --root /host)
# --pid=host       the host's processes in /proc, for the process checks; without it
#                  pass "scan --root /host --proc -" to skip them
# The image runs as root on purpose: reading /etc/shadow, other users' home directories
# and /proc/<pid>/exe of the host needs it. The mount is read-only, the container gets no
# extra capabilities, and spoor never writes to /host.
#
# Base images are pinned by digest (Dependabot keeps them current).

FROM --platform=$BUILDPLATFORM golang:1.26@sha256:65d5c09dbab15c96ac2601955ba8041a92bebc1ccba60a5a4ddb92565566ce45 AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/spoor ./cmd/spoor

# distroless static: CA certificates and time zones, no shell, no package manager; root
# (not the :nonroot variant, see above)
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
ARG VERSION=dev
LABEL org.opencontainers.image.title="spoor" \
      org.opencontainers.image.description="Find intrusion traces on a Linux server (scans the host mounted at /host read-only)" \
      org.opencontainers.image.source="https://github.com/corvus-gateway/spoor" \
      org.opencontainers.image.url="https://github.com/corvus-gateway/spoor" \
      org.opencontainers.image.documentation="https://github.com/corvus-gateway/spoor#readme" \
      org.opencontainers.image.vendor="Corvus Gateway" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/spoor /spoor
ENTRYPOINT ["/spoor"]
CMD ["scan", "--root", "/host", "--proc", "/proc"]
