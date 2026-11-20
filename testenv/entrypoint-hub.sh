#!/usr/bin/env bash
# Hub entrypoint: provisions TLS material on first boot, publishes a flat client
# key file for distro-agnostic clients, then runs a Slider hub.
#
# Required env:
#   HUB_NAME   logical name, used as the TLS SAN and cert file base (e.g. hub1)
# Optional env:
#   HUB_PORT     listener port inside the container (default 8080)
#   VERBOSE      log level: debug|info|warn|error|off (default info)
#   EXTRA_SANS   extra comma-separated SANs to add to the TLS cert, e.g. the
#                host's LAN IP so an off-box client can verify the hub when
#                dialing https://<that-ip>:<mapped-port>.
set -euo pipefail

HUB_NAME="${HUB_NAME:?set HUB_NAME}"
HUB_PORT="${HUB_PORT:-8080}"
VERBOSE="${VERBOSE:-info}"
EXTRA_SANS="${EXTRA_SANS:-}"

export S_HOME=/data/
mkdir -p "$S_HOME"

CERT="${S_HOME}${HUB_NAME}.crt"
KEY="${S_HOME}${HUB_NAME}.key"
JAR="${S_HOME}client-certs.json"
KEYOUT="${S_HOME}client.key"

# Issue the TLS listener cert + CA once. SANs cover the in-network name (clients
# dialing https://HUB_NAME:PORT) and localhost/127.0.0.1 (an operator client on the
# host dialing https://localhost:<mapped>).
if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
  SANS="${HUB_NAME},localhost,127.0.0.1"
  if [[ -n "$EXTRA_SANS" ]]; then
    SANS="${SANS},${EXTRA_SANS}"
  fi
  echo "[hub ${HUB_NAME}] generating TLS material in ${S_HOME} (SANs: ${SANS})"
  slider cert --servername "$SANS" --out "${S_HOME%/}"
fi

# The hub creates client-certs.json shortly after it starts. Publish entry 1's
# private key as a flat file so minimal client images (no jq) can just cat it.
(
  for _ in $(seq 1 120); do
    if [[ -s "$JAR" ]] && jq -e '.["1"].PrivateKey' "$JAR" >/dev/null 2>&1; then
      jq -r '.["1"].PrivateKey' "$JAR" > "$KEYOUT"
      echo "[hub ${HUB_NAME}] published client key to ${KEYOUT}"
      break
    fi
    sleep 1
  done
) &

echo "[hub ${HUB_NAME}] starting on 0.0.0.0:${HUB_PORT}"
exec slider hub \
  --listener-cert "$CERT" \
  --listener-key "$KEY" \
  --address 0.0.0.0 \
  --port "$HUB_PORT" \
  --verbose "$VERBOSE"
