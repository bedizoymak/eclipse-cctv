# syntax=docker/dockerfile:1
# Eclipse CCTV services image (gateway, cloud, probe, fakeonvif). Build context: repository root.
FROM golang:1.26-alpine@sha256:7092ef53ed1c692a612acc4547cd4f7779deff8936f5e12bd0da12e61fc06b95 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
COPY services/go.mod services/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY services/ ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS base
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 eclipse
USER 10001

FROM base AS gateway
COPY --from=build /out/gateway /usr/local/bin/gateway
USER root
RUN mkdir -p /data /keys /recordings && chown 10001 /data /keys /recordings && chmod 700 /data /keys /recordings
USER 10001
EXPOSE 18555/udp 18081/tcp
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s CMD wget -qO- http://127.0.0.1:18081/healthz >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/gateway"]
CMD ["run"]

FROM base AS cloud
COPY --from=build /out/cloud /usr/local/bin/cloud
COPY apps/web/dist /web
USER root
RUN mkdir -p /data && chown 10001 /data && chmod 700 /data
USER 10001
EXPOSE 18080/tcp
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s CMD wget -qO- http://127.0.0.1:18080/api/health >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/cloud"]
CMD ["serve"]

FROM base AS tools
COPY --from=build /out/probe /out/fakeonvif /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/probe"]
