#!/bin/sh
# Portable agent entrypoint (POSIX sh, no bash/jq required) so it runs the same
# on Alpine (musl), Ubuntu/Fedora/Debian (glibc), Kali and the nginx/python/
# postgres bases. It reads the flat key file the hub publishes on the shared
# volume.
#
# Connection modes (pick one):
#   HUB_HOST   dial the hub directly at https://HUB_HOST:HUB_PORT (TLS, needs CA)
#   HUB_URL    dial this URL verbatim instead, e.g. a relay at http://host:8081
#              (http:// = plain ws, no CA); use when the agent cannot reach the
#              hub directly and must tunnel through another agent's relay.
#   LISTENER   "1" to listen instead of dialling: the client waits for a hub to
#              connect to it (hub-side "connect <this>:PORT"). Needs no key/CA.
#
# Optional env:
#   HUB_PORT   hub listener port for HUB_HOST mode (default 8080)
#   RELAY      "1" to also act as a Relay/proxy (accept agents, tunnel to hub)
#   TAGS       comma-separated client tags passed to --tag (e.g. "prod,web")
#   VERBOSE    log level (default info)
#   LISTEN_PORT / LISTEN_ADDR          listener bind port/address (8081 / 0.0.0.0)
#   LISTENER_CERT / LISTENER_KEY       enable a TLS (wss) listener
#   LISTENER_CA                        require & verify the hub's client cert (mTLS)
#   LISTENER_PIN_CERT                  jar id (e.g. 2): pin that hub cert's fingerprint
#                                      (slider auth); read from the hub jar at /data
set -eu

VERBOSE="${VERBOSE:-info}"
KEYF=/data/client.key
CA=/data/ca_cert.pem

# Listener mode: the client does not dial a hub; it listens for an incoming hub
# connection (the hub runs "connect <this-host>:PORT" toward us), so it needs no
# key or CA from the shared volume. TLS/mTLS is optional (certs mounted in).
if [ "${LISTENER:-}" = "1" ] || [ "${LISTENER:-}" = "true" ]; then
  set -- --listener --address "${LISTEN_ADDR:-0.0.0.0}" --port "${LISTEN_PORT:-8081}" --verbose "$VERBOSE"
  if [ -n "${LISTENER_CERT:-}" ] && [ -n "${LISTENER_KEY:-}" ]; then
    set -- "$@" --listener-cert "$LISTENER_CERT" --listener-key "$LISTENER_KEY"
    if [ -n "${LISTENER_CA:-}" ]; then
      set -- "$@" --listener-ca "$LISTENER_CA"
      echo "[listener] TLS/mTLS listener on :${LISTEN_PORT:-8081} (verifying hub client cert)"
    else
      echo "[listener] TLS listener on :${LISTEN_PORT:-8081}"
    fi
  else
    echo "[listener] plain listener on :${LISTEN_PORT:-8081}"
  fi
  # Slider-layer authentication: pin the fingerprint of a hub cert-jar entry, so
  # the hub must dial with the matching --cert-id (which it presents as its SSH
  # host key). LISTENER_PIN_CERT is a jar id; its fingerprint is read from the
  # hub's jar, mounted read-only at /data. Needs jq (alpine: apk).
  if [ -n "${LISTENER_PIN_CERT:-}" ]; then
    command -v jq >/dev/null 2>&1 || apk add --no-cache jq >/dev/null 2>&1 || true
    FP=""
    i=0
    while [ -z "$FP" ]; do
      FP=$(jq -r ".[\"${LISTENER_PIN_CERT}\"].FingerPrint // empty" /data/client-certs.json 2>/dev/null || true)
      [ -n "$FP" ] && break
      i=$((i + 1))
      if [ "$i" -gt 180 ]; then
        echo "[listener] timed out waiting for hub cert #${LISTENER_PIN_CERT} in /data/client-certs.json" >&2
        exit 1
      fi
      sleep 1
    done
    set -- "$@" --fingerprint "$FP"
    echo "[listener] pinning hub cert #${LISTENER_PIN_CERT} fingerprint: $FP"
  fi
  if [ -n "${TAGS:-}" ]; then
    set -- "$@" --tag "$TAGS"
  fi
  exec /slider client "$@"
fi

# Resolve the server address and whether the transport is TLS.
if [ -n "${HUB_URL:-}" ]; then
  SERVER="$HUB_URL"
  case "$SERVER" in
    https://*) USE_TLS=1 ;;
    *)         USE_TLS=0 ;;
  esac
  TARGET="$SERVER"
else
  : "${HUB_HOST:?set HUB_HOST or HUB_URL}"
  HUB_PORT="${HUB_PORT:-8080}"
  SERVER="https://${HUB_HOST}:${HUB_PORT}"
  USE_TLS=1
  TARGET="$HUB_HOST"
fi

echo "[agent -> ${TARGET}] waiting for hub auth material on shared volume"
i=0
while [ ! -s "$KEYF" ] || { [ "$USE_TLS" = 1 ] && [ ! -s "$CA" ]; }; do
  i=$((i + 1))
  if [ "$i" -gt 180 ]; then
    echo "[agent -> ${TARGET}] timed out waiting for key/CA" >&2
    exit 1
  fi
  sleep 1
done

KEY="$(cat "$KEYF")"

# Build the argument list: positional server address first, then flags.
set -- "$SERVER" --key "$KEY" --retry --verbose "$VERBOSE"
if [ "$USE_TLS" = 1 ]; then
  set -- "$@" --tls-ca "$CA"
fi
case "${RELAY:-}" in
  1 | true | yes)
    set -- "$@" --relay
    echo "[agent -> ${TARGET}] relay/proxy mode: accepting downstream agents on :8081"
    ;;
esac
if [ -n "${TAGS:-}" ]; then
  set -- "$@" --tag "$TAGS"
fi

echo "[agent -> ${TARGET}] connecting to ${SERVER}"
exec /slider client "$@"
