"""Log mode: same evaluation, ledger row written, call proceeds, shadow line has no args."""
from contextlib import closing
import json
import sqlite3

import pytest

from test_registration import Context, load


def _shadow(tmp_path):
    path = tmp_path / "canonical-home" / "hermes-gatekeeper" / "shadow.jsonl"
    return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []


def test_log_mode_lets_a_would_block_send_through_and_records_it(monkeypatch, tmp_path):
    module = load(monkeypatch, tmp_path)
    ctx = Context({"mode": "log"})
    module.register(ctx)
    # No consent recorded: enforce mode would block this.
    args = {"command": "imsg send --to +1-555-0199 --text 'secret-body-xyz'"}
    assert ctx.hooks["pre_tool_call"](tool_name="terminal", args=args) is None
    rows = _shadow(tmp_path)
    assert len(rows) == 1 and rows[0]["would"] == "block" and rows[0]["tool"] == "terminal"
    raw = (tmp_path / "canonical-home" / "hermes-gatekeeper" / "shadow.jsonl").read_text()
    assert "secret-body-xyz" not in raw and "555-0199" not in raw
    with closing(sqlite3.connect(tmp_path / "canonical-home" / "hermes-gatekeeper" / "data.db")) as db:
        assert db.execute("select count(*) from decisions where outcome='block'").fetchone()[0] == 1


def test_log_mode_escalation_is_recorded_not_returned(monkeypatch, tmp_path):
    module = load(monkeypatch, tmp_path)
    ctx = Context({"mode": "log"})
    module.register(ctx)
    assert ctx.hooks["pre_tool_call"](tool_name="connectors__gmail__send_email", args={"to": "a@b.c"}) is None
    assert _shadow(tmp_path)[0]["would"] == "approve"


def test_enforce_is_default_and_still_blocks(monkeypatch, tmp_path):
    module = load(monkeypatch, tmp_path)
    ctx = Context()
    module.register(ctx)
    result = ctx.hooks["pre_tool_call"](tool_name="terminal",
                                        args={"command": "imsg send --to +1-555-0199 --text hi"})
    assert result and result["action"] == "block"
    assert _shadow(tmp_path) == []


def test_invalid_mode_fails_closed(monkeypatch, tmp_path):
    from gatekeeper.config import Settings
    with pytest.raises(ValueError):
        Settings.parse({"mode": "off"})
    module = load(monkeypatch, tmp_path)
    ctx = Context({"mode": "off"})
    module.register(ctx)
    result = ctx.hooks["pre_tool_call"](tool_name="terminal",
                                        args={"command": "imsg send --to +1-555-0199 --text hi"})
    assert result and result["action"] == "block"
