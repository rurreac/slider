#!/usr/bin/env python3
"""Print connection details (URL, operator key, fingerprint, TLS CA path, and
listener targets) for each hub in the local Docker Compose test environment.

Usage:
  ./testenv/info.py          # human-readable summary
  ./testenv/info.py --json   # JSON output
"""

import json
import sys
from pathlib import Path

HUBS = [
    {
        "name": "hub1",
        "port": 8441,
        "listener_url": "http://hub1-agent-listener:8081",
        "listener_cert_id": "",
        "listener_mtls_flags": "",
    },
    {
        "name": "hub2",
        "port": 8442,
        "listener_url": "https://hub2-agent-listener-mtls:8081",
        "listener_cert_id": "2",
        "listener_mtls_flags": "--tls-cert /certs/hub-client.crt --tls-key /certs/hub-client.key",
    },
    {
        "name": "hub3",
        "port": 8443,
        "listener_url": "http://web-nginx/slider",
        "listener_cert_id": "1",
        "listener_mtls_flags": "",
    },
]


def load_hub(data_dir: Path, spec: dict) -> dict:
    hub_dir = data_dir / spec["name"]
    cert_json = hub_dir / "server-cert.json"
    ca_pem = hub_dir / "ca_cert.pem"

    info = {
        "name": spec["name"],
        "ready": False,
        "url": f"https://localhost:{spec['port']}",
        "operator_key": "",
        "fingerprint": "",
        "tls_ca": str(ca_pem),
        "mtls": False,
        "listener_url": spec["listener_url"],
        "listener_cert_id": spec["listener_cert_id"],
        "listener_mtls_flags": spec["listener_mtls_flags"],
    }

    if cert_json.is_file() and cert_json.stat().st_size > 0:
        data = json.loads(cert_json.read_text(encoding="utf-8"))
        kp = data.get("KeyPair") or {}
        info["operator_key"] = kp.get("PrivateKey", "")
        info["fingerprint"] = kp.get("FingerPrint", "")
        info["ready"] = bool(info["operator_key"])

    return info


def main() -> int:
    json_mode = "--json" in sys.argv[1:]
    data_dir = Path(__file__).resolve().parent / "data"
    results = [load_hub(data_dir, spec) for spec in HUBS]

    if json_mode:
        print(json.dumps(results, indent=2))
        return 0

    print("Slider Test Environment — Hub Connection Details")
    print("================================================")

    missing = False
    for h in results:
        print(f"\n[{h['name']}]")
        print(f"  Hub URL:      {h['url']}")
        if not h["ready"]:
            print("  Status:       not provisioned yet (run `make testenv-up` and wait a few seconds)")
            missing = True
            continue

        print(f"  Operator Key: {h['operator_key']}")
        print(f"  Fingerprint:  {h['fingerprint']}")
        print(f"  TLS CA:       {h['tls_ca']}")
        print("  mTLS:         off")
        print(f"  Console:      attach {h['url']} --key {h['operator_key']} --tls-ca {h['tls_ca']}")

        parts = [f"connect -H {h['name']} {h['listener_url']}"]
        if h["listener_cert_id"]:
            parts.append(f"--cert-id {h['listener_cert_id']}")
        if h["listener_mtls_flags"]:
            parts.append(h["listener_mtls_flags"])
        print(f"  Listener:     {' '.join(parts)}")

    print("\n[hub3 web app]")
    print("  URL:          http://localhost:8088")

    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
