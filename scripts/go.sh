#!/usr/bin/env bash
# Run the Go toolchain in a container (Go is not installed on the host).
# Usage: scripts/go.sh test ./...    scripts/go.sh build ./cmd/...
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../services" && (pwd -W 2>/dev/null || pwd))"
NET_ARGS=()
if [[ -n "${ECLIPSE_GO_NET:-}" ]]; then NET_ARGS=(--network "$ECLIPSE_GO_NET"); fi
ENV_ARGS=()
for v in ${ECLIPSE_GO_ENV:-}; do ENV_ARGS+=(-e "$v"); done
MSYS_NO_PATHCONV=1 docker run --rm "${NET_ARGS[@]}" "${ENV_ARGS[@]}" \
  -v "${ROOT}:/src" \
  -v eclipse-cctv-gomod:/go/pkg/mod \
  -v eclipse-cctv-gocache:/root/.cache/go-build \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -w /src golang:1.26-alpine go "$@"
