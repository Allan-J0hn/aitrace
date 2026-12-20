import contextlib
import io
import json

import analyze
import tools
import watch


def test_prompt_gets_a_fresh_canary(tmp_path):
    template = tmp_path / "prompt.txt"
    template.write_text("# comment\n\nfirst {canary}\n")
    with contextlib.redirect_stdout(io.StringIO()) as out:
        tools.prompt(str(tmp_path), str(template))
    (prompt,) = json.loads((tmp_path / "prompts.json").read_text())["prompts"]
    assert prompt["text"] == out.getvalue().strip()
    assert prompt["text"] == "first " + prompt["canaries"][0]
    assert prompt["chars"] == len(prompt["text"]) and prompt["sent"] is None


def test_sent_stamps_the_prompt(tmp_path):
    (tmp_path / "prompts.json").write_text(json.dumps({"prompts": [{"text": "a", "sent": None}]}))
    tools.sent(str(tmp_path))
    prompts = json.loads((tmp_path / "prompts.json").read_text())["prompts"]
    assert prompts[0]["sent"] > 1_700_000_000


def test_watch_flags_a_canary_in_a_header():
    rec = {"type": "http", "time": 1.0, "method": "POST", "url": "https://x.example/a",
           "request_headers": {"x-q": "hello zebra7391"}, "request_body": {"text": "{}"}}  # fmt: skip
    with contextlib.redirect_stdout(io.StringIO()) as out:
        watch.show(rec, ["zebra7391"])
    assert "CANARY zebra7391" in out.getvalue()


def test_summary_reports_a_leak(tmp_path):
    rec = {"type": "http", "time": 5.0, "host": "x.example", "url": "https://x.example/a",
           "request_headers": {}, "request_body": {"text": '{"q": "about zebra7391"}'}}  # fmt: skip
    (tmp_path / "flows.jsonl").write_text(json.dumps(rec) + "\n")
    prompts = [{"text": "Tell me about zebra7391", "sent": 1.0}]
    (tmp_path / "prompts.json").write_text(json.dumps({"prompts": prompts}))
    with contextlib.redirect_stdout(io.StringIO()) as out:
        analyze.summary(str(tmp_path))
    assert "PROMPT TEXT LEFT THE DEVICE" in out.getvalue()
    assert "Prompt: 23 characters" in out.getvalue()
    assert (tmp_path / "analysis.txt").exists()
