# syntax=docker/dockerfile:1
#
# Multi-target build for the Slider docker-compose test environment (Linux hubs
# and agents). One build stage compiles the static binary; runtime stages differ
# only in base image so agents can be exercised across distros. The build context
# must be the repository root (see docker-compose.yml) so the source is available
# to compile.

ARG CLIENT_BASE=alpine:3.20

# ---- build: compile the static linux binary once ---------------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Fully static (CGO disabled), so it runs on musl (Alpine), glibc (Debian,
# Ubuntu, Fedora, Arch) and BusyBox alike with no recompilation.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/slider main.go

# ---- hub: alpine + bash + jq (needs a shell and JSON tooling) --------------
FROM alpine:3.20 AS hub
RUN apk add --no-cache bash jq ca-certificates
COPY --from=build /out/slider /usr/local/bin/slider
COPY --chmod=0755 testenv/entrypoint-hub.sh /usr/local/bin/entrypoint-hub.sh
ENTRYPOINT ["/usr/local/bin/entrypoint-hub.sh"]

# ---- client: generic linux agent, base chosen at build time ----------------
# Works on any base that ships /bin/sh (alpine, ubuntu, fedora, arch, nginx,
# postgres, ...). POSIX-sh entrypoint, no jq: it reads the flat key file the hub
# publishes.
FROM ${CLIENT_BASE} AS client
COPY --from=build /out/slider /slider
COPY --chmod=0755 testenv/entrypoint-client.sh /entrypoint-client.sh
ENTRYPOINT ["/bin/sh", "/entrypoint-client.sh"]
