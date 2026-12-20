"""Live view of what leaves the phone during a capture, decoded. Run it next to capture.sh:

venv/bin/python watch.py                 # follows the newest run in captures/
venv/bin/python watch.py RUN_DIR --replay   # show a finished run
"""

import json
import os
import re
import sys
import textwrap
import time
from datetime import datetime

import analyze
import decode

CAPTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")
MAX_FIELDS = 40
SDK_KEYS = {"event", "type", "uuid", "library", "library_version"}
# Google's own system traffic (Play store, Play services): one line each, no fields.
SYSTEM = re.compile(r"(google\.com|googleapis\.com|gstatic\.com|gvt1\.com|wireguard\.com)$")
APP_ANALYTICS = re.compile(r"firebase|crashlytics|app-measurement")
SYSTEM_PORTS = {"123", "5228", "5229", "5230"}  # NTP, Google push messaging
RED, BOLD, DIM, OFF = "\033[31;1m", "\033[1m", "\033[2m", "\033[0m"
if not sys.stdout.isatty():
    RED = BOLD = DIM = OFF = ""


def newest_run():
    runs = [os.path.join(CAPTURES, d) for d in os.listdir(CAPTURES)]
    runs = [r for r in runs if os.path.isdir(r)]
    return max(runs, key=os.path.getmtime) if runs else None


def canaries(run_dir):
    path = os.path.join(run_dir, "prompts.json")
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            prompts = json.load(f)["prompts"]
    except (ValueError, KeyError):
        return []  # being written
    return [c.lower() for p in prompts for c in analyze.canaries_of(p)]


def outgoing(rec):
    kind = rec.get("type")
    return kind in ("http", "dns", "tap") or (
        kind in ("websocket", "tcp", "udp") and rec.get("from_client")
    )


def system(rec):
    if rec.get("type") in ("tcp", "udp"):
        return (rec.get("server") or "").rsplit(":", 1)[-1] in SYSTEM_PORTS
    host = analyze.describe(rec).split("/")[2] if "://" in analyze.describe(rec) else ""
    return bool(SYSTEM.search(host)) and not APP_ANALYTICS.search(host)


def groups(rec):
    """Request fields grouped by event: {"batch[message_sent]": ["message_length=44", ...]}."""
    out = {}
    for (_, where, path), value in analyze.signatures(rec):
        if where != "request":
            continue
        path = path.removeprefix("body.").removeprefix("body")
        root, _, key = path.partition("].")
        root, key = (root + "]", key) if key else ("", path)
        key = key.removeprefix("properties.")
        if key in SDK_KEYS or key.startswith("$") or ".$" in key:
            continue
        out.setdefault(root, []).append(f"{key}={str(value)[:80]}")
    return out


def show(rec, marks):
    values = [str(v).lower() for _, _, v, _ in decode.record_fields(rec)]
    hits = {c for c in marks for v in values if c in v}
    if rec.get("type") == "dns" and not hits:
        return
    when = datetime.fromtimestamp(rec.get("time") or time.time()).strftime("%H:%M:%S")
    line = f"{when}  {analyze.describe(rec)}"
    if system(rec) and not hits:
        print(f"{DIM}{line}{OFF}")
        return
    print(f"{BOLD}{line}{OFF}")
    for canary in sorted(hits):
        print(f"{RED}    !!! CANARY {canary} FOUND IN THIS UPLOAD{OFF}")
    for root, pairs in groups(rec).items():
        more = f"  ... {len(pairs) - MAX_FIELDS} more" if len(pairs) > MAX_FIELDS else ""
        text = "  ".join(pairs[:MAX_FIELDS]) + more
        indent = "      " if root else "    "
        if root:
            print(f"    {root}")
        print(textwrap.fill(text, 110, initial_indent=indent, subsequent_indent=indent))


def follow(run_dir, replay):
    print(f"Watching {os.path.relpath(run_dir)}  (Ctrl+C to quit)")
    files = {name: 0 for name in ("flows.jsonl", "taps.jsonl")}
    if not replay:
        for name in files:
            path = os.path.join(run_dir, name)
            files[name] = os.path.getsize(path) if os.path.exists(path) else 0
    while True:
        marks = canaries(run_dir)
        for name, offset in files.items():
            path = os.path.join(run_dir, name)
            if not os.path.exists(path) or os.path.getsize(path) == offset:
                continue
            with open(path) as f:
                f.seek(offset)
                for line in f:
                    if not line.endswith("\n"):
                        break  # still being written
                    files[name] += len(line.encode())
                    rec = json.loads(line)
                    if outgoing(rec):
                        show(rec, marks)
        if replay:
            return
        if len(sys.argv) < 2 or sys.argv[1].startswith("--"):
            latest = newest_run()
            if latest and latest != run_dir:
                return follow(latest, replay=False)
        time.sleep(0.5)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    run_dir = args[0] if args else newest_run()
    if not run_dir:
        sys.exit("No runs in captures/ yet.")
    try:
        follow(run_dir, replay="--replay" in sys.argv)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
