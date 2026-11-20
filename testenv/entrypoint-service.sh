#!/bin/sh
# hub3 "real environment" tiers: each container runs its ACTUAL service (nginx /
# python app / postgres) AND a co-located slider agent, so the hub3 topology both
# works as an app and is drivable over slider.
#
# The slider agent (call-home, via the normal client entrypoint) runs in the
# background; the real service runs in the foreground, so the container's
# lifecycle follows the service. Pick the tier with ROLE. All config is inlined
# here to keep the file count down -- this is the only extra file the app needs.
set -eu

# Background the slider agent (reads client.key/ca from the mounted hub3 data dir
# and dials hub3, exactly like the other agents).
( /bin/sh /entrypoint-client.sh ) &

case "${ROLE:?set ROLE}" in

  # ---- frontend: nginx serving a page that calls the API through /api --------
  frontend)
    cat > /etc/nginx/conf.d/default.conf <<'CONF'
server {
    listen 80 default_server;
    root /usr/share/nginx/html;
    index index.html;
    location / { try_files $uri $uri/ =404; }
    location /api/ {
        proxy_pass http://app-python:8000/;
        proxy_read_timeout 10s;
    }
}
CONF
    mkdir -p /usr/share/nginx/html
    cat > /usr/share/nginx/html/index.html <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>hub3 widgets</title>
<style>
  body{font:15px system-ui,sans-serif;margin:2rem auto;max-width:34rem;color:#222}
  h1{font-size:1.3rem} .src{color:#666;font-size:.85rem}
  table{border-collapse:collapse;width:100%;margin-top:1rem}
  th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #eee}
  .err{color:#b00}
</style></head><body>
<h1>Widget inventory</h1>
<div class="src" id="src">loading…</div>
<table id="t"><thead><tr><th>ID</th><th>Name</th><th>Qty</th></tr></thead><tbody></tbody></table>
<script>
fetch('/api/').then(r=>r.json()).then(d=>{
  if(d.error){document.getElementById('src').innerHTML='<span class=err>API error: '+d.error+'</span>';return;}
  document.getElementById('src').textContent='served by app-python, read from '+d.source;
  const b=document.querySelector('#t tbody');
  d.widgets.forEach(w=>{const tr=document.createElement('tr');
    tr.innerHTML='<td>'+w.id+'</td><td>'+w.name+'</td><td>'+w.qty+'</td>';b.appendChild(tr);});
}).catch(e=>{document.getElementById('src').innerHTML='<span class=err>'+e+'</span>';});
</script></body></html>
HTML
    echo "[frontend] nginx serving /, proxying /api -> app-python:8000"
    exec nginx -g 'daemon off;'
    ;;

  # ---- app: tiny HTTP API that reads the widgets from the primary DB ---------
  app)
    pip install --no-cache-dir --quiet pg8000 >/dev/null 2>&1 || pip install --quiet pg8000
    cat > /tmp/app.py <<'PY'
import http.server, json, pg8000.native
# Reads the primary: the read replica is isolated on a db-only network and is not
# reachable from the app tier.
DB = dict(host="db-postgres", port=5432, user="app", password="app", database="app")
def widgets():
    con = pg8000.native.Connection(**DB)
    try:
        return con.run("SELECT id, name, qty FROM widgets ORDER BY id")
    finally:
        con.close()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            rows = [{"id": r[0], "name": r[1], "qty": r[2]} for r in widgets()]
            body = json.dumps({"source": "db-postgres (primary)", "widgets": rows}).encode()
            code = 200
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode()
            code = 500
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
print("[app] serving widgets API on :8000 (reads db-postgres primary)", flush=True)
http.server.HTTPServer(("0.0.0.0", 8000), H).serve_forever()
PY
    exec python3 /tmp/app.py
    ;;

  # ---- db-primary: real postgres, seeded, with streaming replication on -------
  db-primary)
    cat > /docker-entrypoint-initdb.d/10-seed-and-replication.sh <<'INIT'
#!/bin/sh
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE TABLE widgets (id serial PRIMARY KEY, name text NOT NULL, qty int NOT NULL);
INSERT INTO widgets (name, qty) VALUES ('alpha', 10), ('beta', 20), ('gamma', 30);
CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD 'replpass';
SQL
# Allow the replica to stream (pg_hba is file-based, not replicated; the replica
# copies this file during base backup).
echo "host replication replicator all trust" >> "$PGDATA/pg_hba.conf"
INIT
    echo "[db-primary] starting postgres (wal_level=replica)"
    exec docker-entrypoint.sh postgres \
      -c wal_level=replica -c max_wal_senders=10 -c hot_standby=on
    ;;

  # ---- db-replica: streaming standby, base-backed-up from the primary ---------
  db-replica)
    until pg_isready -h db-postgres -p 5432 -U replicator >/dev/null 2>&1; do
      echo "[db-replica] waiting for primary db-postgres..."
      sleep 2
    done
    if [ ! -s "$PGDATA/PG_VERSION" ]; then
      echo "[db-replica] base backup from primary"
      rm -rf "${PGDATA:?}/"* 2>/dev/null || true
      PGPASSWORD=replpass pg_basebackup -h db-postgres -p 5432 -U replicator \
        -D "$PGDATA" -Fp -Xs -R -P
      chown -R postgres:postgres "$PGDATA" 2>/dev/null || true
      chmod 700 "$PGDATA" 2>/dev/null || true
    fi
    echo "[db-replica] starting postgres as hot standby"
    exec docker-entrypoint.sh postgres
    ;;

  *)
    echo "entrypoint-service.sh: unknown ROLE '$ROLE'" >&2
    exit 1
    ;;
esac
