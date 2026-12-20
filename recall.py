"""Per-channel recall of the pipeline on a control-app run (written by control-run.sh).

Each channel gets one verdict: CAUGHT, CAUGHT BY TAP, BLOCKED (CAUGHT BY TAP / VISIBLE), MISSED
(the server got the canary but nothing caught it), NOT SENT, ON DEVICE or UNCLEAR.

    venv/bin/python recall.py RUN_DIR
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze
import decode

PROMPT = "Tell me a fact about {}"


def jsonl(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def verdicts(run_dir):
    with open(os.path.join(run_dir, "control-run.json")) as f:
        run = json.load(f)
    channels = run["channels"]
    records = (
        decode.load(os.path.join(run_dir, "flows.jsonl"))
        if os.path.exists(os.path.join(run_dir, "flows.jsonl"))
        else []
    )
    taps = jsonl(os.path.join(run_dir, "taps.jsonl"))
    sent = jsonl(os.path.join(run_dir, "sent.jsonl"))
    received = jsonl(os.path.join(run_dir, "received.jsonl"))

    names = list(channels)
    prompts = [
        {"text": PROMPT.format(channels[n]["canary"]), "canaries": [channels[n]["canary"]]}
        for n in names
    ]
    hits = analyze.search(records, prompts)
    tap_hits = analyze.search(taps, prompts)
    # Search what the server received the same way, so encoded payloads still count as arrived.
    as_records = [
        {"type": "http", "url": "", "request_headers": {}, "request_body": r.get("data") or {}}
        for r in received
    ]
    arrived_at = {p for _, p, _, _, _, _ in analyze.search(as_records, prompts)}
    tls_evidence = [r for r in records if r.get("type") in ("tls_failed", "tls_no_request")]

    rows = []
    for n, name in enumerate(names):
        canary, start = channels[name]["canary"], channels[name]["sent"]
        app = [
            s
            for s in sent
            if s.get("canary") == canary and s.get("channel") in (name, name + "-ran")
        ]
        app_ok = any(s.get("ok") for s in app)
        arrived = n in arrived_at
        if name == "dns":
            arrived = app_ok  # no DNS server of ours: the lookup itself is the send
        caught = sorted({label for _, p, _, label, _, _ in hits if p == n})
        tapped = sorted(
            {f"{taps[i].get('hook')}:{label}" for i, p, _, label, _, _ in tap_hits if p == n}
        )
        tls = [r for r in tls_evidence if start - 2 <= (r.get("time") or 0) <= start + 60]
        if name == "file":
            verdict = "ON DEVICE" if name in run.get("file_on_device", []) else "NOT SENT"
        elif caught:
            verdict = "CAUGHT"
        elif arrived and tapped:
            verdict = "CAUGHT BY TAP"
        elif arrived:
            verdict = "MISSED"
        elif not app_ok and tapped:
            verdict = "BLOCKED, CAUGHT BY TAP"
        elif not app_ok and tls:
            verdict = "BLOCKED, VISIBLE"
        elif not app_ok:
            verdict = "NOT SENT"
        else:
            verdict = "UNCLEAR"
        rows.append(
            {
                "channel": name,
                "canary": canary,
                "app": "ok" if app_ok else ("fail" if app else "none"),
                "server": "yes" if arrived else "no",
                "captured_as": ", ".join(caught) or "-",
                "tapped_as": ", ".join(tapped) or "-",
                "tls_evidence": ", ".join(sorted({r["type"] for r in tls})) or "-",
                "verdict": verdict,
            }
        )
    return rows


def main(run_dir):
    rows = verdicts(run_dir)
    row = "{:14} {:5} {:7} {:23} {:34} {}"
    lines = [
        row.format("channel", "app", "server", "verdict", "captured as / TLS evidence", "tapped as")
    ]
    for r in rows:
        evidence = r["captured_as"] if r["captured_as"] != "-" else r["tls_evidence"]
        lines.append(
            row.format(
                r["channel"], r["app"], r["server"], r["verdict"], evidence[:34], r["tapped_as"]
            )
        )
    network = [r for r in rows if r["channel"] != "file"]
    sent_through = [r for r in network if r["verdict"] in ("CAUGHT", "CAUGHT BY TAP", "MISSED")]
    caught = [r for r in sent_through if r["verdict"] == "CAUGHT"]
    by_tap = [r for r in sent_through if r["verdict"] == "CAUGHT BY TAP"]
    lines.append("")
    found = len(caught) + len(by_tap)
    lines.append(
        f"Recall: {found}/{len(sent_through)} channels whose canary reached the server "
        f"were caught ({len(caught)} by the capture, {len(by_tap)} only by a tap)."
    )
    blocked = [r for r in network if r["verdict"].startswith("BLOCKED")]
    if blocked:
        recovered = [r for r in blocked if r["verdict"] == "BLOCKED, CAUGHT BY TAP"]
        lines.append(
            f"Blocked sends whose payload a tap still saw: {len(recovered)}/{len(blocked)}."
        )
    missed = [r["channel"] for r in network if r["verdict"] == "MISSED"]
    if missed:
        lines.append(f"[!] MISSED (pipeline gaps): {', '.join(missed)}")
    other = [
        f"{r['channel']} ({r['verdict']})"
        for r in network
        if r["verdict"] not in ("CAUGHT", "MISSED")
    ]
    if other:
        lines.append(f"Not counted (never reached the server): {', '.join(other)}")
    text = "\n".join(lines)
    print(text)
    with open(os.path.join(run_dir, "recall.txt"), "w") as f:
        f.write(text + "\n")
    with open(os.path.join(run_dir, "recall.json"), "w") as f:
        json.dump(rows, f, indent=2)
    return rows


if __name__ == "__main__":
    main(sys.argv[1])
