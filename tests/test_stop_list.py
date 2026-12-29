"""One STOP list for every profile, the send door and scripts that send by themselves."""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from test_review import OTHER, P, chats  # noqa: F401  (chats is a fixture)
from test_send_door import World
from test_sends_approval import ask, key_of, ledger_rows, make, verdict

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def shared(tmp_path):
    from gatekeeper import stoplist
    path = tmp_path / "stop.jsonl"
    stoplist.new(path)
    return path


def plain(gk, to):
    return gk.before("terminal", {"command": f"imsg send --service sms --to '{to}' --text hi"})


def profile(folder, shared):
    folder.mkdir()
    return make(folder, stop_list=str(shared), require_consent=False, templates=["hi"])


@pytest.mark.parametrize("how", ["inbound", "owner", "script"])
def test_a_stop_seen_once_holds_every_profile(tmp_path, shared, how):
    from gatekeeper import stoplist
    a, b = profile(tmp_path / "a", shared), profile(tmp_path / "b", shared)
    if how == "inbound":
        a.inbound(platform="sms", source={"user_id": P, "chat_id": P, "chat_type": "dm"}, message_id="m", text="STOP")
    elif how == "owner":
        a.command(f"optout {P}", platform="cli")
    else:
        stoplist.add(shared, P[2:])
    for form in (P, P[1:], P[2:], "555-555-0111"):
        assert "suppressed" in plain(b, form)["message"], form
    assert "suppressed" not in str(plain(b, OTHER))
    assert P[2:] not in shared.read_text() and (os.stat(shared).st_mode & 0o777) == 0o600


@pytest.mark.parametrize("broken", ["missing", "folder", "garbage", "half a line", "link"])
def test_a_list_that_cannot_be_read_stops_the_send(tmp_path, shared, broken):
    gk = profile(tmp_path / "a", shared)
    assert "suppressed" not in str(plain(gk, OTHER)) and "gate_error" not in str(plain(gk, OTHER))
    shared.unlink()
    if broken == "folder":
        shared.mkdir()
    elif broken == "link":
        (tmp_path / "real").write_text("")
        shared.symlink_to(tmp_path / "real")
    elif broken != "missing":
        shared.write_text("nonsense\n" if broken == "garbage" else '{"ids": ["ab')
    assert plain(gk, OTHER)["action"] == "block"
    assert "Gatekeeper: recipient suppressed" not in gk.command(f"optout {P}", platform="cli") or broken in {"garbage", "half a line"}


def test_an_approved_send_and_a_linked_handle_meet_the_shared_list(tmp_path, shared):
    from gatekeeper import stoplist
    ledger = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, stop_list=str(shared), approvals_ledger=str(ledger))
    gk.command(f"link @bob_demo {P}", platform="cli")
    for n, command in enumerate((f"imsg send --to {P[2:]} --text hi", "hermes send -t @bob_demo hi")):
        ledger_rows(ledger, ask(f"ASK-0000000{n}", key_of({"command": command})), verdict(f"ASK-0000000{n}"))
    stoplist.add(shared, P)
    for command in (f"imsg send --to {P[2:]} --text hi", "hermes send -t @bob_demo hi"):
        assert "suppressed" in gk.before("terminal", {"command": command})["message"]


def test_the_send_door_honours_it_and_never_writes_it(tmp_path, shared):
    from gatekeeper import stoplist
    w = World(tmp_path, stop_list=str(shared))
    w.ask(to=P)
    w.yes()
    before = shared.read_text()
    w.door.stop(OTHER)
    assert shared.read_text() == before
    stoplist.add(shared, P[2:])
    assert w.ask(to=P)["reason"] == "that person said STOP" and w.sent() == []
    shared.write_text("garbage\n")
    assert "can't be read" in w.ask(to=OTHER[:-1] + "9")["reason"]


def cli(*args, **env):
    return subprocess.run([sys.executable, "-m", "gatekeeper.stoplist", *map(str, args)], cwd=ROOT, capture_output=True, text=True,
                          timeout=30, env={**os.environ, **env})


def test_a_script_gets_a_plain_answer(tmp_path, chats, monkeypatch):  # noqa: F811
    path = tmp_path / "s.jsonl"
    db = {"GATEKEEPER_CHAT_DB": str(tmp_path / "chats.db")}
    assert cli("check", path, P).returncode == 2  # no list: can't tell
    assert cli("new", path).returncode == 0 and cli("new", path).returncode == 2
    assert cli("check", path, P).returncode == 0
    assert cli("add", path, P).returncode == 0
    assert cli("check", path, P[2:]).returncode == 3
    assert cli("check", path, OTHER).returncode == 0
    assert cli("check", path, OTHER, P).returncode == 3
    assert cli("check", path, "chat-id:1", **db).returncode == 3   # a group with P in it
    assert cli("check", path, "chat-id:2", **db).returncode == 0
    assert cli("check", path, "chat-id:9", **db).returncode == 2
    assert cli("check", path).returncode == 2
    assert json.loads(path.read_text().splitlines()[0])["source"] == "owner"
    assert isinstance(sqlite3.sqlite_version, str)
