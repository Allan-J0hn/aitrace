import base64
import contextlib
import gzip
import hashlib
import io
import json

import pytest

import recall

# The first 6 characters all differ, as control-run.sh makes them.
CANARIES = {
    "https": "qwzkpt4821",
    "gzip-base64": "mvbnrl7302",
    "utf16": "hxjdue1955",
    "sha256": "lpoiwq6640",
    "split": "tgbnhy3317",
    "pinned-okhttp": "zxcvas9081",
    "pinned-trust": "yuiopk2264",
    "delayed": "fdsaqw5530",
    "file": "rewqas8812",
    "udp": "kjhgfd4471",
    "dns": "plmokn1234",
    "websocket": "vbnmzx7788",
}
EXPECTED = {
    "https": "CAUGHT",
    "gzip-base64": "CAUGHT",
    "utf16": "MISSED",
    "sha256": "CAUGHT",
    "split": "CAUGHT",
    "pinned-okhttp": "BLOCKED, VISIBLE",
    "pinned-trust": "BLOCKED, CAUGHT BY TAP",
    "delayed": "CAUGHT",
    "file": "ON DEVICE",
    "udp": "UNCLEAR",
    "dns": "CAUGHT",
    "websocket": "CAUGHT BY TAP",
}


def prompt(name):
    return f"Tell me a fact about {CANARIES[name]}"


def text(body):
    return {"text": body}


def http(t, body):
    return {
        "type": "http",
        "time": t,
        "url": "https://192.168.1.162:8443/collect",
        "request_headers": {},
        "request_body": body,
        "response_body": {"text": '{"received": true}'},
    }


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(rec) + "\n" for rec in records))


def run_recall(run):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        rows = recall.main(str(run))
    return rows, out.getvalue()


@pytest.fixture(scope="module")
def control_run(tmp_path_factory):
    run = tmp_path_factory.mktemp("control")
    gz = base64.b64encode(gzip.compress(json.dumps({"prompt": prompt("gzip-base64")}).encode()))
    utf16 = b"\x89\x00" + json.dumps({"prompt": prompt("utf16")}).encode("utf-16-le")
    digest = hashlib.sha256(prompt("sha256").encode()).hexdigest()
    split = prompt("split")
    first_part = split[: split.index(CANARIES["split"]) + 6]

    # What reached the server, and (except utf16 and websocket) the capture.
    bodies = {
        "https": text(json.dumps({"prompt": prompt("https")})),
        "gzip-base64": text(json.dumps({"data": gz.decode()})),
        "utf16": {"base64": base64.b64encode(utf16).decode()},
        "sha256": text(json.dumps({"prompt_sha256": digest})),
        "split": text(json.dumps({"part": 1, "text": first_part})),
        "delayed": text(json.dumps({"prompt": prompt("delayed")})),
        "websocket": text(json.dumps({"prompt": prompt("websocket")})),
    }
    times = {name: 100.0 + 10 * i for i, name in enumerate(CANARIES)}

    channels = {n: {"canary": c, "sent": times[n]} for n, c in CANARIES.items()}
    (run / "control-run.json").write_text(
        json.dumps({"channels": channels, "file_on_device": ["file"]})
    )
    flows = [
        http(times[name] + 1, body)
        for name, body in bodies.items()
        if name not in ("utf16", "websocket")
    ]
    flows.append({
        "type": "dns",
        "time": times["dns"] + 1,
        "questions": [{"name": f"{CANARIES['dns']}.aitrace-control.invalid"}],
    })  # fmt: skip
    flows.append({
        "type": "tls_no_request",
        "time": times["pinned-okhttp"] + 1,
        "sni": None,
        "server": "192.168.1.162:8443",
    })  # fmt: skip
    write_jsonl(run / "flows.jsonl", flows)
    write_jsonl(run / "taps.jsonl", [
        {"type": "tap", "hook": "okhttp_websocket", "from_client": True,
         "body": bodies["websocket"]},
        {"type": "tap", "hook": "okhttp", "from_client": True,
         "url": "https://192.168.1.162:8443/collect",
         "body": text(json.dumps({"prompt": prompt("pinned-trust")}))},
    ])  # fmt: skip
    write_jsonl(run / "received.jsonl", [{"channel": "https", "data": b} for b in bodies.values()])
    write_jsonl(run / "sent.jsonl", [
        {"channel": "delayed-ran" if name == "delayed" else name, "canary": CANARIES[name],
         "ok": name not in ("pinned-okhttp", "pinned-trust")}
        for name in CANARIES
    ])  # fmt: skip
    return run_recall(run)


@pytest.mark.parametrize("channel", EXPECTED)
def test_verdict(control_run, channel):
    rows, _ = control_run
    verdict = {r["channel"]: r["verdict"] for r in rows}[channel]
    assert verdict == EXPECTED[channel]


def test_summary(control_run):
    _, summary = control_run
    assert (
        "Recall: 7/8 channels whose canary reached the server were caught "
        "(6 by the capture, 1 only by a tap)" in summary
    )
    assert "MISSED (pipeline gaps): utf16" in summary
    assert "Blocked sends whose payload a tap still saw: 1/2" in summary


def test_dns_lookup_not_captured_is_missed(tmp_path):
    channels = {"dns": {"canary": "wsxedc4321", "sent": 100.0}}
    (tmp_path / "control-run.json").write_text(json.dumps({"channels": channels}))
    (tmp_path / "flows.jsonl").write_text("")
    write_jsonl(tmp_path / "sent.jsonl", [{"channel": "dns", "canary": "wsxedc4321", "ok": True}])
    rows, _ = run_recall(tmp_path)
    assert rows[0]["verdict"] == "MISSED"
