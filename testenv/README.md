# Slider docker-compose test environment

A Docker Compose stack that stands up three **hubs** (each Alpine, with TLS +
auth and an exposed host port) and a set of **agents** on a mix of base images,
so an operator client (such as `slider console` or `sliderd`) on your host has real, heterogeneous sessions to attach to
and drive.

## What it runs

| Service             | Role  | Base image      | Hostname    | Host port | Networks              |
|---------------------|-------|-----------------|-------------|-----------|-----------------------|
| `hub1`              | hub   | alpine          | hub1        | 8441      | slider                |
| `hub2`              | hub   | alpine          | hub2        | 8442      | slider                |
| `hub3`              | hub   | alpine          | hub3        | 8443      | slider                |
| `hub1-agent-ubuntu` | agent | ubuntu 24.04    | (auto)      | -         | slider                |
| `hub1-agent-fedora` | agent | fedora 41       | (auto)      | -         | slider                |
| `hub2-agent-alpine` | agent | alpine (musl)   | (auto)      | -         | slider                |
| `hub2-agent-kali`   | agent | kali rolling    | (auto)      | -         | slider                |
| `hub3-web`          | listener | nginx:alpine | web-nginx   | -         | slider, web_net       |
| `hub3-frontend`     | app + agent | nginx:alpine | web-frontend | 8088 | slider, web_net      |
| `hub3-app`          | app + agent + relay | python:alpine | app-python  | - | slider, web_net, db_net |
| `hub3-db`           | app + agent + relay | postgres:alpine | db-postgres | - | db_net, replica_net |
| `hub3-db-replica`   | app + agent | postgres:alpine | db-postgres-replica | - | replica_net      |

The Slider agent is a single **static** Go binary (`CGO_ENABLED=0`), so one
linux build runs unchanged across every base above; the varied bases exercise
packaging/portability, not different binaries.

- **hub1 / hub2** carry a spread of minimal distros (ubuntu, fedora, alpine,
  kali).
- **hub3** runs a **real, working three-tier web app**. Each tier runs its
  *actual* software **and** a co-located slider agent (so the environment both
  functions as an app and is drivable over slider). `slider` is the management
  plane (every agent calls home on it); `web_net` and `db_net` are the data plane:

  ```
  browser → web-frontend (nginx) ──web_net──▶ app-python ──db_net──▶ db-postgres
                                                                       (primary)
                                                            replica_net │ (isolated)
                                                                         ▼
                                                              db-postgres-replica
  ```

  - `web-frontend` serves a page and reverse-proxies `/api` to `app-python`. It
    is on `web_net` only, so it **cannot reach the database directly** — the app
    tier bridges `web_net` and `db_net`.
  - `app-python` is a tiny HTTP API that reads the `widgets` table from the
    **primary** and returns it as JSON.
  - `db-postgres` is the seeded primary. `db-postgres-replica` is a **real
    streaming hot standby** (`pg_basebackup` + WAL), but it is **isolated on
    `replica_net` alone** — it shares a network with nothing but the primary, so
    **only the primary can reach it** (not the app, not the hub).

  The management (slider) path: **`web-frontend` and `app-python` are on the
  `slider` net** and call the hub directly. The database tiers have **no
  management-plane access** and tunnel out through the tier in front of them,
  each running its agent in `--relay` mode, so the hub reaches them along a chain:

  ```
  db-postgres-replica ─▶ db-postgres ─▶ app-python (relay) ─▶ hub3
  ```

  i.e. `db-postgres` dials `http://app-python:8081` and the replica dials
  `http://db-postgres:8081`, so both database tiers appear to the hub as
  **relayed sessions**. Each tier co-runs its slider agent via
  `entrypoint-service.sh`. Separately, `web-nginx` is the listener the hub dials
  into (see below).

  Open **http://localhost:8088** to see the app (the frontend is published there);
  the page lists the widgets the API read from the primary. The other tiers have
  no host port — reach them over slider, e.g. shell into `db-postgres-replica` and
  run `psql -U app -d app -c 'SELECT pg_is_in_recovery()'` to see it is a standby.

## Quick start

From repo root:

```sh
make testenv-up      # build + start detached
make testenv-info    # print hub URLs, operator keys, TLS CA paths, and listener commands
make testenv-down    # stop and remove
```

Or directly:

```sh
cd testenv
docker compose up --build        # add -d to run detached
```

Each hub logs `Creating server session` per connected agent; each agent logs
`Server connected`. Tear down with `docker compose down` (add `rm -rf ./data/hub*`
to also discard generated keys).

## Persistent hub fingerprints

Each hub stores its key material in a per-hub directory bind-mounted at
`./data/<hub>/`. The hub runs with `--ca-store` (forced on in hub mode), which
reads/writes `server-cert.json` under `S_HOME` (`/data`). Because the hub's
fingerprint is derived from that stored key, **each hub keeps the same
fingerprint across restarts and image rebuilds** — the bind mount is untouched
by `docker compose build`. Fingerprints only change if you delete `./data/hub*`.

## How the pieces authenticate

Provisioned automatically on first boot into `./data/<hub>/`:

- **`entrypoint-hub.sh`** runs `slider cert` once (SANs `<hub>`, `localhost`,
  `127.0.0.1`, plus any `EXTRA_SANS`), starts the hub, and publishes entry 1 of
  the auto-created client cert jar as a flat `client.key` file.
- **`entrypoint-client.sh`** (POSIX sh, no jq) waits for `client.key` and
  `ca_cert.pem`, then connects with `--key` + `--tls-ca`.

## Attaching an operator client

An operator client attaches to a hub using that hub's own key:

- **URL:** `https://localhost:8441` (hub2 -> 8442, hub3 -> 8443)
- **Operator key:** `jq -r '.KeyPair.PrivateKey' ./data/hub1/server-cert.json`
- **TLS CA:** `./data/hub1/ca_cert.pem`

## Listener-mode agents (the hub dials out)

Most agents call home to their hub. Three agents instead **listen** and wait for
a hub to connect out to them (session role `agent/l`), in rising order of what
the connecting hub must present:

- `hub1-agent-listener` — plain `ws` listener on `:8081`. No TLS, no auth.
- `hub2-agent-listener-mtls` — `wss` listener on `:8081` with **mTLS *and* slider
  authentication**. It **requires and verifies the hub's client certificate** (its
  self-signed `hub2-server.crt` plus the test CA `ca.crt` from the shared `certs`
  volume; the hub presents `hub-client.crt`), **and pins hub2's cert-jar entry #2
  fingerprint** — so the hub must dial with `--cert-id 2`.
- `web-nginx` (service `hub3-web`) — the hub3 listener **behind nginx**, all plain
  **http**. nginx (`:80`) **reverse-proxies the `/slider` path** to a slider http
  listener bound to **127.0.0.1:8081 only** (the local interface — nginx is the
  only way in). There is **no TLS and no mTLS**; authentication is slider's own: it
  **pins hub3's cert-jar entry #1 fingerprint**, so the hub must dial with
  `--cert-id 1`.

Only the hub2 listener uses certs; the `listener-certgen` one-shot mints them into
the shared `certs` volume (`hub2-server.*`, the CA `ca.*`, and the hub's
`hub-client.*`), and the `hub2` container mounts it read-only so it can present the
client cert when it dials. hub3 is plain http and needs none.

> **About `--cert-id N` / slider authentication:** a listener authenticates the
> hub by its SSH **host key** fingerprint (`--fingerprint`). On a `connect`,
> `--cert-id N` makes the hub present its cert-jar entry *N* as that host key
> (slider's `AddHostKey` swaps in that cert). So a listener that pins jar entry
> *N* is satisfied only by a connect that passes `--cert-id N`. hub2 pins #2,
> hub3 pins #1.

Nothing connects to them automatically — an operator (such as `slider console` or `sliderd`) tells the hub to dial.

### From the slider console

Use `connect -H <hub> <url> [flags]`:

```
connect -H hub1 http://hub1-agent-listener:8081

connect -H hub2 https://hub2-agent-listener-mtls:8081 --cert-id 2 \
        --tls-cert /certs/hub-client.crt --tls-key /certs/hub-client.key

connect -H hub3 http://web-nginx/slider --cert-id 1
```

- The `--tls-cert`/`--tls-key` paths (hub2) are as the **hub2 container** sees
  them, from the `certs` volume mounted into it.
- The hub3 URL is plain **`http://`** on nginx's `:80`, with the **`/slider`** path
  nginx proxies; no cert flags, just `--cert-id 1` for the slider-auth check.

A successful connect shows up as a new `agent/l` session on the hub.

### Using the operator API / UI

Attach to the hub first (see **Attaching an operator client** — hub2 is
`https://localhost:8442`, hub3 `https://localhost:8443`). Then open **Connect to
listener…** (the button on the Sessions view, or the per-hub menu in the Workspace
host tree) and fill it in.

**hub3** (plain http, nginx reverse-proxied, slider-auth cert #1):

| Field              | Value                                   |
|--------------------|-----------------------------------------|
| Dialing hub        | `hub3` (fixed when opened from the menu) |
| Scheme             | `http`                                  |
| Listener address   | `web-nginx/slider`                      |
| mTLS               | off (no toggle under `http`)            |
| Advanced ▸ Cert ID | `#1`                                    |

**hub2** (wss + mTLS, slider-auth cert #2):

| Field              | Value                                   |
|--------------------|-----------------------------------------|
| Dialing hub        | `hub2`                                  |
| Scheme             | `https`                                 |
| Listener address   | `hub2-agent-listener-mtls:8081`         |
| mTLS               | **on**                                  |
| Client certificate | `/certs/hub-client.crt`                 |
| Client key         | `/certs/hub-client.key`                 |
| Advanced ▸ Cert ID | `#2`                                    |

Notes specific to the dialog:
- Clients build the URL as `<scheme>://<address>`, so the **address carries the
  `/slider` path** for hub3 (`web-nginx/slider` → `http://web-nginx/slider`).
- Open **Advanced** to set **Cert ID** — it maps to `--cert-id`, and it must match
  what the listener pins (hub3 → `#1`, hub2 → `#2`), or the connect is rejected.
- hub2's cert/key **Browse…** buttons open the file picker **on the hub2 host**
  (over SFTP), so you can navigate to `/certs` and pick the files directly.
- hub1 needs nothing: scheme `http`, address `hub1-agent-listener:8081`, mTLS off,
  Cert ID `None`.

## Customizing

- **More/fewer agents or distros:** copy a `hubN-agent-*` service; set its
  `build.args.CLIENT_BASE` to any base with `/bin/sh`, keep its `HUB_HOST` and
  `./data/hubN:/data` volume. Services sharing a base reuse the built image.
- **More hubs:** copy a hub block with a new `HUB_NAME`, host port and
  `./data/<name>` volume, plus agents.
- **Verbosity:** set `VERBOSE: debug` on any service.

## Notes

- Images compile `slider` from the repo root; the Compose build context is `..`.
- `./data/` is git-ignored (generated keys and per-hub state).
