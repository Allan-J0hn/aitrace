"""Load the Frida scripts into an app; console output to frida.log, tap reports to taps.jsonl.

venv/bin/python frida_runner.py --usb --pid PID --out RUN_DIR script.js...
venv/bin/python frida_runner.py --local --spawn "command" --out RUN_DIR script.js...   (tests)
"""

import argparse
import base64
import json
import os
import shlex
import signal
import sys
import threading
import time
from pathlib import Path

import frida_tools

import frida

JAVA_BRIDGE = Path(frida_tools.__file__).parent / "bridges" / "java.js"


def body(data):
    if not data:
        return {"text": ""}
    try:
        return {"text": data.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode()}


def main():
    parser = argparse.ArgumentParser()
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--usb", action="store_true", help="the connected phone or emulator")
    where.add_argument("--local", action="store_true", help="a process on this PC (offline tests)")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--pid", type=int)
    target.add_argument("--spawn", help="command to start under Frida (with --local, for tests)")
    parser.add_argument("--out", required=True)
    parser.add_argument("scripts", nargs="+")
    args = parser.parse_args()
    if args.spawn and not args.local:
        parser.error("--spawn is only for --local (spawning crashes zygote on the phone)")

    log = open(os.path.join(args.out, "frida.log"), "a", buffering=1)
    taps = open(os.path.join(args.out, "taps.jsonl"), "a", buffering=1)
    lock = threading.Lock()

    def say(line):
        with lock:
            log.write(line.rstrip("\n") + "\n")

    def on_message(message, data):
        if (
            message["type"] == "send"
            and isinstance(message.get("payload"), dict)
            and "tap" in message["payload"]
        ):
            meta = message["payload"]
            text = meta.pop("text", None)
            record = {
                "type": "tap",
                "time": time.time(),
                "from_client": True,
                "hook": meta.pop("tap"),
                **meta,
                "body": body(data) if data else {"text": text or ""},
            }
            with lock:
                taps.write(json.dumps(record) + "\n")
        elif message["type"] == "error":
            say(f"[script error] {message.get('description')}\n{message.get('stack', '')}")
        else:
            say(f"[message] {json.dumps(message.get('payload'))[:500]}")

    device = frida.get_usb_device(timeout=10) if args.usb else frida.get_local_device()
    pid = device.spawn(shlex.split(args.spawn)) if args.spawn else args.pid
    session = device.attach(pid)
    # Frida 17 no longer gives scripts the Java bridge; add it the way the frida CLI does.
    prelude = (
        "(function () {\n"
        + JAVA_BRIDGE.read_text(encoding="utf-8")
        + "\nObject.defineProperty(globalThis, 'Java', { value: bridge });\n})();\n"
    )
    source = prelude + "\n".join(
        f"// ---- {os.path.basename(p)}\n" + Path(p).read_text(encoding="utf-8")
        for p in args.scripts
    )
    script = session.create_script(source, name="aitrace")
    script.set_log_handler(lambda level, text: say(text))
    script.on("message", on_message)

    stop = threading.Event()
    session.on("detached", lambda reason, crash: (say(f"[runner] detached: {reason}"), stop.set()))
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    script.load()
    if args.spawn:
        device.resume(pid)
    say(f"[runner] {len(args.scripts)} script(s) loaded into PID {pid} at {time.time():.3f}")
    stop.wait()
    try:
        script.unload()
        session.detach()
    except frida.InvalidOperationError:
        pass  # the app is already gone


if __name__ == "__main__":
    sys.exit(main())
