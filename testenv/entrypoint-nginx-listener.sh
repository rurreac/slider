#!/bin/sh
# hub3 listener behind nginx (role agent/l), reused on the hub3-web container.
#
# Everything is plain HTTP here -- no TLS, no mTLS. Authentication is slider's own
# SSH-layer host-key pin only.
#
# Layout inside this container:
#   nginx :80   -> L7 reverse proxy: location /slider -> the slider listener.
#   slider      -> http (ws) listener bound to 127.0.0.1:8081 ONLY, so the agent
#                  is reachable solely through nginx. It pins the hub's cert-jar
#                  entry #1 fingerprint (--fingerprint); that is the host key the
#                  hub presents when it dials with --cert-id 1, so the connect must
#                  carry the right slider identity.
#
# Needs jq to read the pinned fingerprint from hub3's mounted (read-only) jar;
# installed at boot (this container has outbound on the slider net).
set -eu

apk add --no-cache jq >/dev/null

# Wait for hub3's client-cert jar entry #1 fingerprint.
FP=""
i=0
while :; do
  FP=$(jq -r '.["1"].FingerPrint // empty' /data/client-certs.json 2>/dev/null || true)
  [ -n "$FP" ] && break
  i=$((i + 1))
  if [ "$i" -gt 180 ]; then
    echo "[nginx-listener] timed out waiting for hub3 jar entry #1 in /data/client-certs.json" >&2
    exit 1
  fi
  sleep 1
done
echo "[nginx-listener] requiring hub slider identity (jar #1 fingerprint): $FP"

# slider http listener, localhost only; nginx is the sole reachable front.
set -- --listener --address 127.0.0.1 --port 8081 \
  --fingerprint "$FP" --verbose "${VERBOSE:-info}"
if [ -n "${TAGS:-}" ]; then
  set -- "$@" --tag "$TAGS"
fi
/slider client "$@" &

# nginx: plain http on :80, reverse-proxying the /slider WebSocket to slider.
cat > /etc/nginx/conf.d/default.conf <<'NGINX'
server {
    listen 80 default_server;

    location /slider {
        proxy_pass http://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 86400;
    }

    location / { return 404; }
}
NGINX

echo "[nginx-listener] starting nginx (:80 -> /slider -> slider http on 127.0.0.1:8081)"
exec nginx -g 'daemon off;'
