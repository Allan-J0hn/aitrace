"""Search a capture run for the prompts that were sent, and for metadata about them.

Reads flows.jsonl, taps.jsonl and prompts.json from RUN_DIR (prompts.json is optional), e.g.
    {"prompts": [{"text": "Tell me a fact about zebra7391", "sent": 1795188793.4}]}
Prints canary hits, prompt-related metadata and a per-host table (also written to hosts.csv).

    venv/bin/python analyze.py RUN_DIR [--all]
"""

import base64
import contextlib
import csv
import hashlib
import json
import math
import os
import re
import sys
import textwrap
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import decode


def canaries_of(prompt):
    return prompt.get("canaries") or re.findall(
        r"\b(?=\w*[a-zA-Z])(?=\w*\d)\w{6,}\b", prompt["text"]
    )


def base64_pieces(data):
    """How `data` looks inside a larger base64 blob, for each of the three alignments."""
    pieces = []
    for shift, skip in ((0, 0), (1, 2), (2, 3)):
        encoded = base64.b64encode(b"\x00" * shift + data).decode()
        piece = encoded[skip : len(encoded) - 4]  # edges depend on the neighbouring bytes
        if len(piece) >= 6:
            pieces += [piece, piece.replace("+", "-").replace("/", "_")]
    return pieces


def needles(prompt):
    out = []
    for canary in canaries_of(prompt):
        out.append((f"text:{canary}", canary.lower(), False))
        if len(canary) >= 8:
            out.append((f"prefix:{canary[:6]}", canary[:6].lower(), False))
        out += [(f"base64:{canary}", piece, True) for piece in base64_pieces(canary.encode())]
    text = prompt["text"]
    for variant in {text, text.strip(), text.strip().lower()}:
        for algo in ("md5", "sha1", "sha256"):
            digest = hashlib.new(algo, variant.encode()).digest()
            out.append((f"hash:{algo}", digest.hex(), False))
            out.append((f"hash:{algo}", base64.b64encode(digest).decode().rstrip("="), True))
    return out


def raw_uploads(rec):
    if rec.get("type") == "http":
        return [("request", rec.get("request_body")), ("response", rec.get("response_body"))]
    return [("request" if rec.get("from_client") else "response", rec.get("body"))]


def search(records, prompts):
    hits = []
    for n, prompt in enumerate(prompts):
        finds = needles(prompt)
        raw = [
            (c, c.lower().encode(enc))
            for c in canaries_of(prompt)
            for enc in ("utf-8", "utf-16-le", "utf-16-be")
        ]
        for i, rec in enumerate(records):
            full = set()
            for where, path, value, via in decode.record_fields(rec, responses=True):
                if not isinstance(value, str):
                    continue
                lowered = value.lower()
                for label, needle, case in finds:
                    if (needle in value) if case else (needle in lowered):
                        if label.startswith("prefix") and any(
                            h[2] == path and h[3].startswith("text") for h in hits if h[0] == i
                        ):
                            continue
                        hits.append((i, n, path, label, where, via))
                        if label.startswith("text:"):
                            full.add((where, label[5:]))
            for where, body in raw_uploads(rec):
                data = decode.record_bytes(body).lower() if body else b""
                for canary, encoded in raw:
                    if encoded in data and (where, canary) not in full:
                        hits.append((i, n, "body", f"raw:{canary}", where, "undecoded"))
    return hits


EVENT_KEYS = ("event", "event_name", "eventName", "name", "type")
NOT_CONDITIONS = {"text", "sent", "first_token", "answered", "canaries"}
PREFER = {"chars": 3, "chars_trimmed": 2, "bytes": 2, "words": 1, "lines": 1}
NUMBER = re.compile(r"^-?\d+(\.\d+)?$")


def signatures(rec):
    """(host, where, path) for each field sent; array items are named after their event, so
    batch[3].x becomes batch[message_sent].x and the same field can be compared across uploads."""
    fields = [f for f in decode.record_fields(rec) if f[0] in ("request", "url")]
    labels = {}
    for _, path, value, _ in fields:
        for key in EVENT_KEYS:
            if isinstance(value, str) and path.endswith(f"].{key}") and value:
                labels.setdefault(path[: -len(key) - 1], value)
    host = rec.get("host") or rec.get("server") or ""
    out = []
    for where, path, value, _ in fields:
        prefix, named = "", ""
        for part in re.split(r"(\[\d+\])", path):
            prefix += part
            if not part.startswith("["):
                named += part
            elif prefix in labels:
                named += f"[{labels[prefix]}]"
            else:
                named += "[]"
        out.append(((host, where, named), value))
    return out


def number(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return float(value) if isinstance(value, str) and NUMBER.match(value.strip()) else None


def properties(n, prompt):
    text = prompt["text"]
    props = {
        "chars": len(text),
        "chars_trimmed": len(text.strip()),
        "bytes": len(text.encode()),
        "words": len(text.split()),
        "lines": text.count("\n") + 1,
        "order": n,
    }
    times = {}
    if prompt.get("sent") and prompt.get("first_token"):
        times["time_to_first_token"] = prompt["first_token"] - prompt["sent"]
    if prompt.get("sent") and prompt.get("answered"):
        times["time_to_answer"] = prompt["answered"] - prompt["sent"]
    if prompt.get("first_token") and prompt.get("answered"):
        times["generation_time"] = prompt["answered"] - prompt["first_token"]
    return props, times


def close(value, seconds):
    # Seconds only for fractional values: small whole numbers would match short durations by chance.
    scales = (1000, 1) if value != int(value) else (1000,)
    return seconds > 0 and any(
        abs(value - seconds * scale) <= 0.1 * seconds * scale for scale in scales
    )


def value_matches(value, props, times):
    names = [k for k, v in props.items() if k != "order" and v >= 10 and value == v]
    return names + [k for k, seconds in times.items() if close(value, seconds)]


def pearson(xs, ys):
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    sx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    sy = math.sqrt(sum((y - my) ** 2 for y in ys))
    return (
        None if not sx or not sy else sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / (sx * sy)
    )


def metadata(records, prompts):
    timed = sorted((p["sent"], n) for n, p in enumerate(prompts) if p.get("sent"))
    if not timed:
        return {"error": "no prompt has a 'sent' time"}
    sigs = sorted(
        ((rec.get("time") or 0, i, signatures(rec)) for i, rec in enumerate(records)),
        key=lambda s: s[0],
    )

    # Each record that came after a prompt, with the latest prompt before it.
    after = []
    for t, i, fields in sigs:
        earlier = [n for sent, n in timed if sent <= t]
        if earlier:
            after.append((t, i, fields, earlier[-1]))

    baseline = {sig for t, _, fields in sigs if t < timed[0][0] for sig, _ in fields}
    return {
        "triggered": prompt_triggered(after, baseline, prompts),
        "values": matching_values(after, prompts),
        "tracking": tracking_fields(after, [n for _, n in timed], prompts),
        "known": {(sig[0], tail(sig[2])) for sig in baseline},
    }


def prompt_triggered(after, baseline, prompts):
    """Fields never seen before the first prompt."""
    triggered = {}
    for t, i, fields, n in after:
        for sig, value in fields:
            if sig in baseline:
                continue
            entry = triggered.setdefault(
                sig,
                {"prompts": set(), "delay": t - prompts[n]["sent"], "value": value, "record": i},
            )
            entry["prompts"].add(n)
    return triggered


def matching_values(after, prompts):
    """Numbers equal to a length or timing of the prompt they follow."""
    values = []
    for t, i, fields, n in after:
        props, times = properties(n, prompts[n])
        for sig, value in fields:
            num = number(value)
            if num is None:
                continue
            names = value_matches(num, props, times)
            if names:
                values.append((n, sig, value, names, t - prompts[n]["sent"], i))
    return values


def tracking_fields(after, order, prompts):
    """Fields whose first value after each prompt follows the prompts."""
    per_field = {}
    for _, _, fields, n in after:
        for sig, value in fields:
            per_field.setdefault(sig, {}).setdefault(n, value)
    props = {n: properties(n, prompts[n]) for n in order}
    conditions = sorted({k for p in prompts for k in p} - NOT_CONDITIONS)

    tracking = []
    for sig, per_prompt in per_field.items():
        ns = [n for n in order if n in per_prompt]
        if len(ns) < 2 or len({json.dumps(per_prompt[n]) for n in ns}) < 2:
            continue
        nums = [number(per_prompt[n]) for n in ns]
        if None not in nums:
            why = numeric_link(nums, ns, props)
            if why:
                tracking.append((sig, why, ns, per_prompt))
        for cond in conditions:
            if splits_by(cond, ns, per_prompt, prompts):
                tracking.append((sig, f"splits by {cond}", ns, per_prompt))
    return tracking


def numeric_link(nums, ns, props):
    counts, times = props[ns[0]]
    merged = {n: {**props[n][0], **props[n][1]} for n in ns}
    exact, best = [], None
    for name in sorted({**counts, **times}):
        prop = [merged[n].get(name) for n in ns]
        if None in prop or len(set(prop)) < 2:
            continue
        if name in times:
            equal = all(close(v, x) for v, x in zip(nums, prop))
        else:
            equal = nums == prop
        if equal:
            exact.append(name)
        elif len(ns) >= 3:
            r = pearson(nums, prop)
            if r is not None and r >= 0.95 and (best is None or rank(r, name) > rank(*best)):
                best = (r, name)
    if exact:
        return f"equals {' = '.join(exact)} for every prompt"
    if best:
        return f"rises and falls with {best[1]} (r={best[0]:.2f})"
    return None


def rank(r, name):
    # on equal correlation, prefer the simpler measure (chars over words)
    return round(r, 2), PREFER.get(name, 0)


def splits_by(cond, ns, per_prompt, prompts):
    groups = {}
    for n in ns:
        groups.setdefault(json.dumps(prompts[n].get(cond)), set()).add(json.dumps(per_prompt[n]))
    one_value_each = all(len(g) == 1 for g in groups.values())
    return len(groups) >= 2 and one_value_each and len(set().union(*groups.values())) == len(groups)


def tail(path):
    return path.rsplit("].", 1)[-1]


ATTACH = re.compile(r"loaded into PID \d+ at (\d+\.\d+)")


def attach_time(run_dir):
    path = os.path.join(run_dir, "frida.log")
    if os.path.exists(path):
        with open(path, errors="replace") as f:
            found = ATTACH.search(f.read())
        if found:
            return float(found.group(1))
    return None


def ip_of(server):
    return (server or "").rsplit(":", 1)[0].strip("[]")


COUNTS = (
    "decrypted",
    "bytes_up",
    "tls_failed_client",
    "tls_failed_server",
    "silent_tls",
    "tcp",
    "udp",
    "websocket",
    "dns",
    "tapped",
)


def hosts(records, attached=None):
    names = {}  # IP -> name, from the run's DNS answers
    for rec in records:
        if rec.get("type") == "dns":
            for answer in rec.get("answers") or []:
                if answer.get("data"):
                    names.setdefault(str(answer["data"]), answer.get("name"))

    def host_of(rec):
        kind = rec.get("type")
        if kind == "dns":
            return ((rec.get("questions") or [{}])[0].get("name") or "?").rstrip(".")
        if kind == "http":
            return rec.get("host") or urlsplit(rec.get("url") or "").hostname or "?"
        if rec.get("sni"):
            return rec["sni"]
        if rec.get("url"):
            return urlsplit(rec["url"]).hostname or "?"
        ip = ip_of(rec.get("server"))
        return names.get(ip) or ip or "?"

    rows = {}
    for rec in records:
        kind = rec.get("type")
        host = host_of(rec)
        if host not in rows:
            rows[host] = {
                "host": host,
                **dict.fromkeys(COUNTS, 0),
                "first": None,
                "failure_times": [],
            }
        row = rows[host]
        t = rec.get("time")
        if t and (row["first"] is None or t < row["first"]):
            row["first"] = t
        if kind == "http":
            row["decrypted"] += 1
            row["bytes_up"] += len(decode.record_bytes(rec.get("request_body")))
        elif kind in ("tcp", "udp", "websocket"):
            row[kind] += 1
            if rec.get("from_client"):
                row["bytes_up"] += len(decode.record_bytes(rec.get("body")))
        elif kind == "tls_failed":
            row["tls_failed_client" if rec.get("side") == "client" else "tls_failed_server"] += 1
            row["failure_times"].append(t or 0)
        elif kind == "tls_no_request":
            row["silent_tls"] += 1
            row["failure_times"].append(t or 0)
        elif kind == "dns":
            row["dns"] += 1
        elif kind == "tap":
            row["tapped"] += 1

    for row in rows.values():
        failed = row["tls_failed_client"] + row["tls_failed_server"]
        flags = []
        if (failed or row["silent_tls"]) and not row["decrypted"] and not row["tapped"]:
            flags.append("BLIND")
        elif failed and row["decrypted"]:
            flags.append("PARTLY BLIND")
        if row["failure_times"] and attached and all(ft < attached for ft in row["failure_times"]):
            flags.append("before attach")
        row["flags"] = ", ".join(flags)

    def order(row):
        blind, partly = row["flags"].startswith("BLIND"), row["flags"].startswith("PARTLY")
        return not blind, not partly, -row["bytes_up"], row["host"]

    return sorted(rows.values(), key=order)


def report_hosts(records, run_dir, show_all=False):
    attached = attach_time(run_dir)
    rows = hosts(records, attached)
    columns = ["host", "flags", *COUNTS, "first"]
    with open(os.path.join(run_dir, "hosts.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row[c] for c in columns])
    blind = sum(r["flags"].startswith("BLIND") for r in rows)
    partly = sum(r["flags"].startswith("PARTLY") for r in rows)
    note = "" if attached else " (attach time unknown)"
    print(
        f"\n== Hosts: {len(rows)}, {blind} blind, {partly} partly blind{note}; all in hosts.csv =="
    )
    print(
        f"   {'host':40} {'decrypt':>7} {'up':>8} {'tls-fail c/s':>12} {'silent':>6} "
        f"{'tcp':>4} {'udp':>4} {'dns':>4} {'tap':>4}  flags"
    )
    for row in rows if show_all else rows[:30]:
        mark = "[!]" if row["flags"].startswith(("BLIND", "PARTLY")) else "   "
        fails = f"{row['tls_failed_client']:>5}/{row['tls_failed_server']:<6}"
        tcp = row["tcp"] + row["websocket"]
        print(
            f"{mark}{row['host'][:40]:40} {row['decrypted']:7} {row['bytes_up']:8} {fails} "
            f"{row['silent_tls']:6} {tcp:4} {row['udp']:4} {row['dns']:4} "
            f"{row['tapped']:4}  {row['flags']}"
        )
    if len(rows) > 30 and not show_all:
        print(f"... {len(rows) - 30} more (--all, or hosts.csv)")
    return rows


def show_sig(sig):
    host, where, path = sig
    return f"{host} {path}" if where == "request" else f"{host} url:{path}"


def weak(value):
    num = number(value)
    return num == int(num) and abs(num) < 100


def triggered_events(found):
    """Prompt-triggered fields grouped by (host, event or endpoint)."""
    events = {}
    for sig, e in found["triggered"].items():
        key = (sig[0], re.sub(r"\].*", "]", sig[2]) if "[" in sig[2] else sig[2])
        events.setdefault(key, []).append((sig, e))
    return events


def report_metadata(records, prompts, show_all=False):
    found = metadata(records, prompts)
    if "error" in found:
        print(f"\n== Metadata search skipped: {found['error']} ==")
        return found
    events = triggered_events(found)
    print(
        f"\n== Prompt-triggered uploads: {len(events)} new event(s)/endpoint(s) after a prompt =="
    )

    def prompts_of(items):
        return set().union(*(e["prompts"] for _, e in items))

    def first_delay(items):
        return min(e["delay"] for _, e in items)

    ranked = sorted(events.items(), key=lambda kv: (-len(prompts_of(kv[1])), first_delay(kv[1])))
    for (host, root), items in ranked if show_all else ranked[:20]:
        items.sort(key=lambda item: (host, tail(item[0][2])) in found["known"])
        delay = first_delay(items)
        after = sorted(prompts_of(items))
        print(
            f"[?] {host} {root}  first {delay:.1f}s after prompt {after[0]}, after prompts {after}"
        )
        for sig, e in items[:12]:
            new = "new" if (host, tail(sig[2])) not in found["known"] else "   "
            print(f"   {new} {sig[2]} = {str(e['value'])[:60]}")
        if len(items) > 12:
            print(f"      ... {len(items) - 12} more field(s)")
    if len(ranked) > 20 and not show_all:
        print(f"... {len(ranked) - 20} more (--all)")
    print(f"\n== Values matching a prompt property: {len(found['values'])} ==")
    for n, sig, value, names, delay, _ in sorted(found["values"], key=lambda v: (weak(v[2]), v[4])):
        label = "  (weak: small whole number)" if weak(value) else ""
        print(
            f"[!] prompt {n}: {show_sig(sig)} = {value}  matches {', '.join(names)}  "
            f"({delay:.1f}s after){label}"
        )
    print(f"\n== Fields tracking prompts: {len(found['tracking'])} ==")
    for sig, why, ns, per_prompt in found["tracking"]:
        print(f"[!] {show_sig(sig)}  {why}: " + ", ".join(f"p{n}={per_prompt[n]}" for n in ns))
    return found


def describe(rec):
    if rec.get("type") == "tap":
        return f"tap {rec.get('hook')} {rec.get('sni') or rec.get('server') or ''}"[:110]
    target = rec.get("url") or rec.get("server") or ""
    if rec.get("type") == "dns":
        target = ",".join(q.get("name", "") for q in rec.get("questions") or [])
    if rec.get("type") == "tls_failed":
        target = f"{rec.get('sni')} ({rec.get('server')})"
    return f"{rec.get('type')} {rec.get('method', '')} {target}".replace("  ", " ")[:110]


def load_run(run_dir):
    for name in ("flows.jsonl", "flows.json"):
        path = os.path.join(run_dir, name)
        if os.path.exists(path):
            records = decode.load(path)
            break
    else:
        sys.exit(f"No flows.jsonl or flows.json in {run_dir}")
    taps = os.path.join(run_dir, "taps.jsonl")
    if os.path.exists(taps):
        records += decode.load(taps)
    prompts_file = os.path.join(run_dir, "prompts.json")
    if not os.path.exists(prompts_file):
        return records, []
    with open(prompts_file) as f:
        return records, json.load(f)["prompts"]


def main(run_dir, show_all=False):
    records, prompts = load_run(run_dir)
    print(f"{len(records)} records, {len(prompts)} prompt(s)")
    for n, prompt in enumerate(prompts):
        canaries = ", ".join(canaries_of(prompt)) or "NONE"
        chars = len(prompt["text"])
        print(f"  prompt {n}: {prompt['text'][:70]!r}  {chars} chars  canaries: {canaries}")
    if not prompts:
        print("[!] No prompts.json: hosts only.")
    elif not any(canaries_of(p) for p in prompts):
        print("[!] No canaries: only hashes of the full prompts are searched.")
    hits = search(records, prompts)
    print(f"\n== Canary search: {len(hits)} hit(s) ==")
    for i, n, path, label, where, via in hits:
        rec = records[i]
        print(f"[!] prompt {n}  {label:22} {where:8} {describe(rec)}")
        port, t = rec.get("client_port"), rec.get("time")
        print(f"      at {path}  [{via}]  client_port={port}  time={t}")
    if not hits:
        print("No hits.")
    found = report_metadata(records, prompts, show_all)
    report_hosts(records, run_dir, show_all)
    return hits, found


def datetime_of(t):
    return time.strftime("%H:%M:%S", time.localtime(t))


def summary(run_dir):
    """A short verdict on screen; the full report goes to analysis.txt."""
    with open(os.path.join(run_dir, "analysis.txt"), "w") as f, contextlib.redirect_stdout(f):
        hits, found = main(run_dir)
    records, prompts = load_run(run_dir)
    print(f"\n== Result ({len(records)} records) ==")
    for prompt in prompts:
        when = (
            "sent at " + datetime_of(prompt["sent"])
            if prompt.get("sent")
            else "never marked as sent"
        )
        print(f"Prompt: {len(prompt['text'])} characters, {when}")
    if hits:
        print(f"[!] PROMPT TEXT LEFT THE DEVICE: {len(hits)} hit(s)")
        for i, n, path, label, _, _ in hits[:10]:
            print(f"    prompt {n}: {label} in {describe(records[i])}  at {path}")
    else:
        print("Prompt text: not found anywhere (canaries, hashes and encodings searched).")
    if "error" in found:
        print(f"Metadata: not checked ({found['error']}).")
    else:
        events = triggered_events(found)
        print(f"Uploads that only appeared after the prompt: {len(events)}")
        for (host, root), items in list(events.items())[:15]:
            fresh = [
                (tail(sig[2]).removeprefix("properties."), e["value"])
                for sig, e in items
                if (host, tail(sig[2])) not in found["known"]
            ]
            fresh.sort(key=lambda kv: number(kv[1]) is None)  # numbers (lengths, timings) first
            shown = "  ".join(f"{k}={str(v)[:40]}" for k, v in fresh[:10])
            print(f"    {host}  {root.removeprefix('body.')}")
            if shown:
                print(
                    textwrap.fill(
                        shown, 110, initial_indent="        ", subsequent_indent="        "
                    )
                )
        for n, sig, value, names, _, _ in found["values"][:10]:
            print(f"[!] prompt {n}: {show_sig(sig)} = {value} matches its {', '.join(names)}")
        for sig, why, _, _ in found["tracking"][:10]:
            print(f"[!] {show_sig(sig)} {why}")
    rows = hosts(records, attach_time(run_dir))
    blind = sum(r["flags"].startswith("BLIND") for r in rows)
    partly = sum(r["flags"].startswith("PARTLY") for r in rows)
    print(f"Hosts: {len(rows)} contacted, {blind} blind, {partly} partly blind.")
    print(f"Full report: {os.path.join(run_dir, 'analysis.txt')}")


if __name__ == "__main__":
    if "--summary" in sys.argv:
        summary(sys.argv[1])
    else:
        main(sys.argv[1], show_all="--all" in sys.argv)
