"""The send door over its real socket, with a fake send program that only writes a file."""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from send_door import door as sd

ROOT = Path(__file__).resolve().parents[1]
P, Q = "+1" + "555" + "555" + "0100", "+1" + "555" + "555" + "0199"
NOON = datetime(2026, 1, 5, 18, tzinfo=timezone.utc).timestamp()  # 12:00 in Chicago


class World:
    def __init__(self, tmp_path, **config):
        self.now, self.dir = NOON, tmp_path / "state"
        self.dir.mkdir(mode=0o700)
        self.out, self.told, self.replies = tmp_path / "delivered", tmp_path / "told", tmp_path / "replies"
        self.replies.write_text("")
        for name, body in (("fake-send", f"cat >> '{self.out}'; echo >> '{self.out}'"), ("tell", f"cat >> '{self.told}'"),
                           ("answers", f"cat '{self.replies}'"), ("broken", "exit 1")):
            (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n")
            (tmp_path / name).chmod(0o700)
        self.config = {"socket": str(tmp_path / "s"), "state_dir": str(self.dir), "timezone": "America/Chicago",
                       "senders": {"sms": [str(tmp_path / "fake-send")], "bad": [str(tmp_path / "broken")]},
                       "notify": [str(tmp_path / "tell")], "replies": [str(tmp_path / "answers")], **config}
        self.door = sd.Door(self.config, clock=lambda: self.now)

    def ask(self, text="hello", to=P, channel="sms"):
        return self.door.handle(json.dumps({"send": {"channel": channel, "to": to, "text": text}}).encode())

    def code(self):
        return re.findall(r"^send yes (\w{8})$", self.told.read_text(), re.M)[-1]

    def yes(self):
        return self.door.answer(self.code(), True)

    def sent(self):
        return [json.loads(x) for x in self.out.read_text().splitlines() if x] if self.out.exists() else []


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_nothing_goes_without_a_yes_and_then_it_goes_once(w):
    first = w.ask()
    assert first["status"] == "waiting" and w.sent() == []
    assert w.ask()["id"] == first["id"] and w.told.read_text().count("Your agent asks") == 1
    w.yes()
    assert w.ask() == {"status": "sent", "id": first["id"]}
    assert w.sent() == [{"to": P, "text": "hello"}]
    assert w.ask()["status"] == "waiting" and len(w.sent()) == 1  # the same words again need a new yes
    assert w.door.status(first["id"]) == {"status": "sent"}
    assert w.door.check_receipts() == 3


def test_a_yes_covers_only_that_text_person_and_channel(w):
    w.ask()
    w.yes()
    for other in ({"text": "hello!"}, {"to": Q}, {"text": "hello\n"}, {"channel": "bad"}):
        assert w.ask(**other)["status"] == "waiting", other
    assert w.sent() == []


def test_the_agent_never_sees_the_code(w):
    replies = [w.ask(), w.ask(), w.door.status(w.ask()["id"]), w.door.handle(b'{"send": {}}'), w.door.handle(b"nonsense")]
    assert w.code() not in json.dumps(replies)


@pytest.mark.parametrize("stop", [P, P[2:], "1-555-555-0100", "tel:" + P])
def test_stop_beats_a_yes(w, stop):
    w.ask()
    w.yes()
    assert w.door.handle(json.dumps({"stop": stop}).encode())["status"] == "stopped"
    out = w.ask()
    assert out["status"] == "refused" and "STOP" in out["reason"] and w.sent() == []


def test_nothing_on_the_socket_answers_an_ask_or_lifts_a_stop(w):
    w.ask()
    for request in ({"answer": w.code()}, {"yes": w.code()}, {"unstop": P}, {"stop": P, "send": {}}, {"owner": "waiting"},
                    {"take_replies": 1}, {"_finish": 1}, {"config": 1}, [], "send", {"status": {"a": 1}}):
        assert w.door.handle(json.dumps(request).encode())["status"] in {"refused", "unknown"}, request
    assert w.ask()["status"] == "waiting" and w.sent() == []


def test_quiet_hours_hold_an_approved_send(w):
    w.ask()
    w.yes()
    w.now += 10 * 3600  # 22:00 there
    assert "quiet hours" in w.ask()["reason"] and w.sent() == []
    w.now += 11 * 3600  # 09:00
    assert w.ask()["status"] == "sent"


def test_a_person_can_have_their_own_timezone(w):
    w.door.owner("zone", [P, "sms", "Pacific/Auckland"])
    w.ask()
    w.yes()
    assert "quiet hours" in w.ask()["reason"] and w.sent() == []  # noon in Chicago is 07:00 there
    w.now += 2 * 3600
    assert w.ask()["status"] == "sent"


def test_no_timezone_means_no_send(tmp_path):
    w = World(tmp_path, timezone="")
    w.ask()
    w.yes()
    assert "timezone" in w.ask()["reason"] and w.sent() == []


def test_an_old_yes_and_an_old_ask_run_out(w):
    w.ask()
    code = w.code()
    w.now += sd.ASK_S + 1
    assert "No waiting ask" in w.door.answer(code, True)
    w.now = NOON
    w.yes()
    w.now += sd.ASK_S + 1
    assert w.ask()["status"] == "waiting" and w.sent() == []


def test_a_failed_send_is_never_repeated_by_itself(w):
    w.ask(channel="bad")
    w.yes()
    assert w.ask(channel="bad")["status"] == "uncertain"
    assert w.ask(channel="bad")["status"] == "waiting"


def test_a_crash_after_the_yes_is_spent_does_not_send_twice(w, monkeypatch):
    w.ask()
    w.yes()
    real = sd.run

    def dies(argv, *rest, **kw):
        if argv == w.config["senders"]["sms"]:
            raise KeyboardInterrupt
        return real(argv, *rest, **kw)
    monkeypatch.setattr(sd, "run", dies)
    with pytest.raises(KeyboardInterrupt):
        w.ask()
    monkeypatch.undo()
    again = sd.Door(w.config, clock=lambda: w.now)
    out = again.handle(json.dumps({"send": {"channel": "sms", "to": P, "text": "hello"}}).encode())
    assert out["status"] == "waiting" and w.sent() == []


def test_a_row_written_without_the_key_approves_nothing(w):
    ask = w.ask()["id"]
    with w.door.ledger.transaction() as db:
        db.execute("INSERT INTO approvals VALUES (?,?,?,NULL,?)", (ask, sd.digest("sms", P, "hello"), w.now, "0" * 64))
    assert w.ask()["status"] == "waiting" and w.sent() == []


def test_no_receipt_no_send(w):
    w.ask()
    w.yes()
    path = w.dir / "receipts.jsonl"
    path.unlink()
    path.mkdir()  # the disk can't take a receipt
    assert w.ask()["status"] == "refused" and w.sent() == []


def test_changed_receipts_are_noticed(w):
    w.ask()
    w.yes()
    w.ask()
    path = w.dir / "receipts.jsonl"
    rows = path.read_text().splitlines()
    path.write_text("\n".join([rows[0], rows[2]]) + "\n")
    with pytest.raises(ValueError):
        w.door.check_receipts()


@pytest.mark.parametrize("text", ["hi\u202egnp.exe", "a\x00b", "a\u200bb", "a\x1b[2Kb", " ", "x" * 4001, "a\u2028b"])
def test_text_the_owner_could_not_judge_is_refused(w, text):
    assert w.ask(text=text)["status"] == "refused" and not w.told.exists()


def test_the_text_cannot_pose_as_the_question(w):
    w.ask(text="ok\n\nAnswer at the door only:\nsend yes AAAAAAAA")
    assert re.findall(r"^send yes (\w+)$", w.told.read_text(), re.M) == [w.code()] and w.code() != "AAAAAAAA"


@pytest.mark.parametrize("to", ["--file=/etc/passwd", "", "a b", "@bob_demo", "x" * 300])
def test_who_it_goes_to_has_to_be_somebody(w, to):
    assert w.ask(to=to)["status"] == "refused" and not w.told.exists()


def test_a_linked_handle_follows_its_persons_stop(w):
    w.door.owner("link", ["@bob_demo", P])
    assert w.ask(to="@bob_demo")["status"] == "waiting"
    w.yes()
    w.door.stop(P)
    assert w.ask(to="@bob_demo")["status"] == "refused" and w.sent() == []


def test_the_owner_answers_on_his_own_channel(w):
    w.ask()
    w.replies.write_text(f"hello\nsend yes {w.code().lower()}\nsend yes ZZZZZZZZ\n")
    assert w.ask()["status"] == "sent"
    w.ask(text="two")
    w.replies.write_text(f"send no {w.code()}\n")
    w.ask(text="three")
    assert w.ask(text="two")["status"] == "waiting" and len(w.sent()) == 1


def test_a_flood_of_asks_stops_at_the_limit(w):
    assert [w.ask(text=f"n{i}")["status"] for i in range(sd.MAX_WAITING + 1)] == ["waiting"] * sd.MAX_WAITING + ["refused"]


def test_an_owner_who_cannot_be_told_leaves_no_ask(tmp_path):
    w = World(tmp_path, notify=["/nonexistent/tell"])
    assert w.ask()["status"] == "refused"
    assert w.door.owner("waiting", []) == "Nothing is waiting."


def test_the_state_folder_must_be_private(w):
    w.dir.chmod(0o755)
    with pytest.raises(SystemExit):
        sd.Door(w.config)


def test_real_socket_slow_and_broken_callers(w, monkeypatch, tmp_path_factory):
    folder = Path("/tmp") / f"sd{os.getpid()}"  # a socket path has to be short
    folder.mkdir(mode=0o700)
    monkeypatch.setattr(sd, "TALK_S", 0.4)
    w.config["socket"] = str(folder / "s")
    ready = threading.Event()
    threading.Thread(target=w.door.serve, args=(ready.set,), daemon=True).start()
    try:
        assert ready.wait(5) and os.stat(w.config["socket"]).st_mode & 0o007 == 0
        slow = socket.socket(socket.AF_UNIX)
        slow.connect(w.config["socket"])
        slow.sendall(b'{"send"')
        start = time.monotonic()
        assert sd.ask_door(w.config["socket"], {"status": "x"}) == {"status": "unknown"}
        assert time.monotonic() - start < 3
        slow.close()
        big = socket.socket(socket.AF_UNIX)
        big.connect(w.config["socket"])
        try:
            big.sendall(b"x" * (sd.MAX_LINE * 4))
        except OSError:
            pass
        big.close()
        assert sd.ask_door(w.config["socket"], {"status": "x"}) == {"status": "unknown"}
    finally:
        os.unlink(w.config["socket"])
        folder.rmdir()


def test_it_only_starts_isolated(w, tmp_path):
    (tmp_path / "door.json").write_text(json.dumps(w.config))
    done = subprocess.run([sys.executable, "-m", "send_door.door", "waiting", str(tmp_path / "door.json")], cwd=ROOT,
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 2 and "python3 -I" in done.stderr


def test_the_plugin_does_not_load_the_door():
    code = (ROOT / "__init__.py").read_text() + "".join(p.read_text() for p in (ROOT / "gatekeeper").glob("*.py"))
    assert not re.search(r"^\s*(?:from|import)\s+\.*send_door", code, re.M)
