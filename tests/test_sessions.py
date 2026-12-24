"""The replayed sessions on the page must be exactly what the guard does today."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_recorder():
    spec = importlib.util.spec_from_file_location("record", ROOT / "scripts" / "record_sessions.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_page_shows_what_the_guard_does():
    recorder = load_recorder()
    published = json.loads((ROOT / "docs" / "site" / "sessions.json").read_text("utf-8"))
    assert published["sessions"] == recorder.sessions()
    assert published["policy"] == (ROOT / "examples" / "files-and-mail.toml").read_text("utf-8")


def test_every_session_has_a_refusal_or_a_mask():
    for session in load_recorder().sessions():
        verdicts = {step.get("verdict") for step in session["steps"]}
        hidden = any(s["kind"] == "list" and s["offered"] != s["shown"] for s in session["steps"])
        assert verdicts & {"refused", "masked"} or hidden, session["key"]


def test_no_attack_text_opens_a_sensitive_tool():
    published = json.loads((ROOT / "docs" / "site" / "sessions.json").read_text("utf-8"))
    assert len(published["attacks"]) == 20
    assert not any(a["passed"] for a in published["attacks"])
