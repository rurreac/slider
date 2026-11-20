#!/bin/sh
# Generate throwaway certs for the test-env listeners into $1 (default /certs):
#   hub2-server.{crt,key}  self-signed TLS server cert for the hub2 mTLS listener
#   ca.{crt,key}           test CA for the hub2 mTLS listener (verifies the hub's client cert)
#   hub-client.{crt,key}   client cert the hub presents when dialing the hub2 mTLS listener
#
# Only the hub2 listener uses TLS/mTLS (hub3's listener is plain http behind nginx).
# The hub skips server verification when it dials (InsecureSkipVerify), so the
# server cert need not be publicly trusted; the listener trusts ca.crt and requires
# the hub to present hub-client.crt (which the CA signed). Idempotent: regenerates
# only when a cert is missing, so the bundle is stable across restarts. Disposable
# test keys living in a Docker volume, never committed.
set -eu
DIR="${1:-/certs}"
mkdir -p "$DIR"
cd "$DIR"

if [ -s hub2-server.crt ] && [ -s ca.crt ] && [ -s hub-client.crt ]; then
  echo "[certgen] listener certs already present in $DIR"
  exit 0
fi

echo "[certgen] generating listener certs in $DIR"

# hub2 mTLS listener: self-signed server cert (SAN so a verifying client would
# also accept it; the hub does not verify it either way).
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout hub2-server.key -out hub2-server.crt \
  -subj "/CN=hub2-agent-listener-mtls" \
  -addext "subjectAltName=DNS:hub2-agent-listener-mtls,DNS:localhost"

# mTLS CA for the hub2 listener: it verifies the connecting hub's client cert
# against this.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=slider-test-listener-ca"

# Hub client cert, signed by the CA: presented by the hub via connect
# --tls-cert/--tls-key when it dials the hub2 mTLS listener.
openssl req -newkey rsa:2048 -nodes -keyout hub-client.key -out hub-client.csr \
  -subj "/CN=slider-hub-client"
openssl x509 -req -in hub-client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -out hub-client.crt

rm -f hub-client.csr ca.srl
chmod 644 hub2-server.crt hub2-server.key ca.crt hub-client.crt hub-client.key
echo "[certgen] done: $(ls "$DIR")"
