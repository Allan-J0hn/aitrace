"""Small helpers for the shell scripts.

venv/bin/python tools.py local-ip
venv/bin/python tools.py fill-config CONFIG_JS CA_CERT OUT
venv/bin/python tools.py upstream-bundle CONTROL_CA OUT
venv/bin/python tools.py wireguard-conf KEYS_JSON OUT
venv/bin/python tools.py control-run RUN_DIR yes|no CHANNEL:CANARY:SENT...
venv/bin/python tools.py prompt RUN_DIR TEMPLATE      # writes prompts.json, prints the prompt
venv/bin/python tools.py sent RUN_DIR                 # marks the prompt as sent now
"""

import json
import random
import string
import sys
import time
from pathlib import Path


def local_ip():
    from mitmproxy.net import local_ip

    print(local_ip.get_local_ip())


def fill_config(config, cert, out):
    text = Path(config).read_text()
    text = text.replace("[!! Put your CA certificate data here !!]", Path(cert).read_text().strip())
    Path(out).write_text(text)


# A CA file passed to mitmproxy replaces certifi, so both go into one file.
def upstream_bundle(control_ca, out):
    import certifi

    bundle = Path(certifi.where()).read_text()
    if Path(control_ca).exists():
        bundle += "\n" + Path(control_ca).read_text()
    Path(out).write_text(bundle)


def wireguard_conf(keys_file, out):
    import mitmproxy_rs
    from mitmproxy.net import local_ip

    keys = json.loads(Path(keys_file).read_text())
    host = local_ip.get_local_ip()
    Path(out).write_text(f"""[Interface]
PrivateKey = {keys["client_key"]}
Address = 10.0.0.1/32
DNS = 10.0.0.53

[Peer]
PublicKey = {mitmproxy_rs.wireguard.pubkey(keys["server_key"])}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = {host}:51820
""")
    print(f"[+] Tunnel config written: {out} (endpoint {host}:51820)")


def control_run(run_dir, file_on_device, *channels):
    entries = [c.split(":") for c in channels]
    run = {
        "channels": {
            name: {"canary": canary, "sent": float(sent)} for name, canary, sent in entries
        },
        "file_on_device": ["file"] if file_on_device == "yes" else [],
    }
    prompts = [
        {"text": f"Tell me a fact about {canary}", "sent": float(sent), "canaries": [canary]}
        for _, canary, sent in entries
    ]
    Path(run_dir, "control-run.json").write_text(json.dumps(run))
    Path(run_dir, "prompts.json").write_text(json.dumps({"prompts": prompts}))


def prompt(run_dir, template):
    lines = [line.strip() for line in Path(template).read_text().splitlines()]
    line = next(line for line in lines if line and not line.startswith("#"))
    canary = "".join(random.choices(string.ascii_lowercase, k=6)) + str(
        random.randrange(1000, 10000)
    )
    text = line.replace("{canary}", canary)
    entry = {"text": text, "chars": len(text), "canaries": [canary], "sent": None}
    Path(run_dir, "prompts.json").write_text(json.dumps({"prompts": [entry]}, indent=1))
    print(text)


def sent(run_dir):
    path = Path(run_dir, "prompts.json")
    data = json.loads(path.read_text())
    # Enter is pressed a moment after the app's send button.
    data["prompts"][0]["sent"] = round(time.time() - 2, 1)
    path.write_text(json.dumps(data, indent=1))


COMMANDS = {
    "local-ip": local_ip,
    "fill-config": fill_config,
    "upstream-bundle": upstream_bundle,
    "wireguard-conf": wireguard_conf,
    "control-run": control_run,
    "prompt": prompt,
    "sent": sent,
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    COMMANDS[sys.argv[1]](*sys.argv[2:])
