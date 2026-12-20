import base64
import contextlib
import gzip
import hashlib
import io
import json
import os

import pytest

import analyze

PROMPT = "Tell me a fact about zebra7391"
CANARY = "zebra7391"


def http(body, url="https://t.example/api", resp=None):
    stored = (
        {"text": body} if isinstance(body, str) else {"base64": base64.b64encode(body).decode()}
    )
    return {
        "type": "http",
        "url": url,
        "request_headers": {},
        "request_body": stored,
        "response_body": {"text": resp or ""},
    }


def write_run(path, records, prompts=None, frida_log=None):
    (path / "flows.jsonl").write_text("".join(json.dumps(rec) + "\n" for rec in records))
    if prompts is not None:
        (path / "prompts.json").write_text(json.dumps({"prompts": prompts}))
    if frida_log is not None:
        (path / "frida.log").write_text(frida_log)


def run_quietly(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


# Canary search

sha = hashlib.sha256(PROMPT.strip().lower().encode()).hexdigest()
blob = base64.b64encode(os.urandom(13) + CANARY.encode() + os.urandom(11)).decode()
utf16_tcp = {
    "type": "tcp",
    "server": "1.2.3.4:9000",
    "from_client": True,
    "body": {
        "base64": base64.b64encode(b"\x81\x02" + CANARY.encode("utf-16-be") + b"\xff").decode()
    },
}

# (name, record, expected label prefix, or None for a decoy)
CASES = [
    ("json field", http(json.dumps({"q": f"Tell me a fact about {CANARY.upper()}"})), "text:"),
    ("sha256 of prompt", http(json.dumps({"h": sha})), "hash:sha256"),
    ("base64 in a blob", http(json.dumps({"blob": blob})), "base64:"),
    ("truncated", http(json.dumps({"q": "Tell me a fact about zebra7"})), "prefix:"),
    ("utf-16be raw tcp", utf16_tcp, "text:"),
    ("server echo", http("{}", resp=json.dumps({"answer": f"About {CANARY}: ..."})), "text:"),
    ("dns label", {"type": "dns", "questions": [{"name": f"{CANARY}.x.example"}]}, "text:"),
    ("decoy: other word", http(json.dumps({"q": "zebra crossing 7391"})), None),
    (
        "decoy: tls failure",
        {"type": "tls_failed", "sni": "pinned.example", "server": "1.1.1.1:443"},
        None,
    ),
]


@pytest.fixture(scope="module")
def canary_hits(tmp_path_factory):
    run = tmp_path_factory.mktemp("canary")
    write_run(run, [rec for _, rec, _ in CASES], prompts=[{"text": PROMPT, "sent": 0}])
    hits, _ = run_quietly(analyze.main, str(run))
    return hits


@pytest.mark.parametrize("i", range(len(CASES)), ids=[name for name, _, _ in CASES])
def test_canary_search(canary_hits, i):
    expect = CASES[i][2]
    labels = {label for rec_i, _, _, label, _, _ in canary_hits if rec_i == i}
    if expect is None:
        assert not labels
    else:
        assert any(label.startswith(expect) for label in labels), labels


def test_taps_searched_with_empty_capture(tmp_path):
    body = json.dumps({"d": base64.b64encode(gzip.compress(PROMPT.encode())).decode()})
    tap = {
        "type": "tap",
        "hook": "ssl_write",
        "time": 5.0,
        "from_client": True,
        "server": "1.2.3.4:443",
        "client_port": 40000,
        "body": {"text": body},
    }
    write_run(tmp_path, [], prompts=[{"text": PROMPT}])
    (tmp_path / "taps.jsonl").write_text(json.dumps(tap) + "\n")
    hits, _ = run_quietly(analyze.main, str(tmp_path))
    assert len(hits) == 1 and hits[0][3].startswith("text:")


def test_canary_picked_from_prompt():
    assert analyze.canaries_of({"text": PROMPT}) == [CANARY]


# Metadata search


def event(t, name, props):
    body = json.dumps({"batch": [{"event": name, "properties": {"platform": "android", **props}}]})
    return {
        "type": "http",
        "time": t,
        "host": "us.i.posthog.com",
        "url": "https://us.i.posthog.com/batch/",
        "request_headers": {},
        "request_body": {"text": body},
    }


def words(n):
    return ("lorem ipsum " * n)[:n]


# (length, sent, first_token, answered, attachment), lengths deliberately out of order
PROMPTS = [
    (173, 200.0, 202.0, 210.0, False),
    (12, 300.0, 301.0, 303.0, True),
    (6000, 400.0, 409.0, 460.0, False),
    (1900, 500.0, 504.0, 520.0, True),
]
NOISE = [7, 91, 13, 55]


@pytest.fixture(scope="module")
def metadata(tmp_path_factory):
    records = [event(100.0, "app_opened", {"session": "s-0"})]
    for n, (length, sent, first, answered, attach) in enumerate(PROMPTS):
        records.append(event(sent + 1, "message_sent", {
            "message_length": length,
            "length_bucket": round(length, -2),
            "message_index": n,
            "has_attachment": attach,
            "random_id": os.urandom(6).hex(),
            "noise": NOISE[n],
        }))  # fmt: skip
        records.append(event(answered + 3, "response_received", {
            "ttft_ms": round((first - sent) * 1000 * 1.04),
            "total_s": round((answered - sent) * 0.97, 2),
        }))  # fmt: skip
    prompts = [
        {"text": words(length), "sent": sent, "first_token": first, "answered": answered,
         "attachment": attach}
        for length, sent, first, answered, attach in PROMPTS
    ]  # fmt: skip
    run = tmp_path_factory.mktemp("metadata")
    write_run(run, records, prompts=prompts)
    _, found = run_quietly(analyze.main, str(run))
    return found


def field(sig):
    return sig[2].rsplit(".", 1)[-1]


def test_prompt_triggered_events(metadata):
    triggered = {sig[2].split("]")[0] + "]" for sig in metadata["triggered"]}
    assert {"body.batch[message_sent]", "body.batch[response_received]"} <= triggered
    assert "body.batch[app_opened]" not in triggered


def test_value_matches(metadata):
    hits = {(field(sig), name) for _, sig, _, names, _, _ in metadata["values"] for name in names}
    assert ("message_length", "chars") in hits
    assert ("ttft_ms", "time_to_first_token") in hits
    assert ("total_s", "time_to_answer") in hits


def test_tracking_fields(metadata):
    why = {field(sig): reason for sig, reason, _, _ in metadata["tracking"]}
    assert why["message_length"].startswith("equals") and "chars" in why["message_length"]
    assert why["length_bucket"].startswith("rises and falls with chars ")
    assert why["message_index"] == "equals order for every prompt"
    assert why["has_attachment"].split(" (")[0] == "splits by attachment"
    assert why["ttft_ms"] == "equals time_to_first_token for every prompt"
    assert why["total_s"] == "equals time_to_answer for every prompt"


def test_one_line_per_tracking_field(metadata):
    sigs = [sig for sig, *_ in metadata["tracking"]]
    assert len(sigs) == len(set(sigs))


@pytest.mark.parametrize("decoy", ["random_id", "noise", "platform"])
def test_decoys_not_tracking(metadata, decoy):
    assert decoy not in {field(sig) for sig, *_ in metadata["tracking"]}


# Hosts table

HOST_RECORDS = [
    {"type": "dns", "time": 1.0, "questions": [{"name": "push.example"}],
     "answers": [{"name": "push.example", "type": "A", "data": "9.9.9.9"}]},
    {"type": "http", "time": 2.0, "host": "ok.example", "url": "https://ok.example/a",
     "request_body": {"text": "x" * 50}},
    {"type": "tls_failed", "time": 3.0, "side": "client", "sni": "early.example",
     "server": "1.1.1.1:443"},
    {"type": "tls_no_request", "time": 20.0, "sni": "silent.example", "server": "2.2.2.2:443"},
    {"type": "http", "time": 21.0, "host": "mixed.example", "url": "https://mixed.example/",
     "request_body": {"text": ""}},
    {"type": "tls_failed", "time": 22.0, "side": "client", "sni": "mixed.example",
     "server": "3.3.3.3:443"},
    {"type": "tls_failed", "time": 23.0, "side": "client", "sni": "tapped.example",
     "server": "4.4.4.4:443"},
    {"type": "tap", "time": 23.0, "hook": "okhttp", "url": "https://tapped.example/x",
     "body": {"text": "y"}},
    {"type": "tcp", "time": 24.0, "server": "9.9.9.9:5228", "from_client": True,
     "body": {"text": "zz"}},
]  # fmt: skip


@pytest.fixture(scope="module")
def hosts(tmp_path_factory):
    run = tmp_path_factory.mktemp("hosts")
    # Frida attached at t=10
    (run / "frida.log").write_text("[runner] 9 script(s) loaded into PID 123 at 10.000\n")
    rows = run_quietly(analyze.report_hosts, HOST_RECORDS, str(run))
    return {r["host"]: r for r in rows}, run


def test_failures_before_attach(hosts):
    rows, _ = hosts
    assert rows["early.example"]["flags"] == "BLIND, before attach"


def test_silent_tls_is_blind(hosts):
    rows, _ = hosts
    assert rows["silent.example"]["flags"] == "BLIND"


def test_decrypted_plus_failure_is_partly_blind(hosts):
    rows, _ = hosts
    assert rows["mixed.example"]["flags"] == "PARTLY BLIND"


def test_tapped_host_not_blind(hosts):
    rows, _ = hosts
    assert rows["tapped.example"]["flags"] == ""


def test_decrypted_host(hosts):
    rows, _ = hosts
    assert rows["ok.example"]["flags"] == "" and rows["ok.example"]["bytes_up"] == 50


def test_raw_tcp_named_through_dns(hosts):
    rows, _ = hosts
    assert rows["push.example"]["tcp"] == 1


def test_hosts_csv_written(hosts):
    _, run = hosts
    assert (run / "hosts.csv").exists()
