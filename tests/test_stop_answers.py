"""A STOP is never lost, and a STOP check never says ok when it isn't sure."""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from people import ANN, ANN_MAIL, BEN, BEN_MAIL, CAT
from test_send_door import World
from test_sends_approval import ask, key_of, ledger_rows, make, verdict

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def chat_db(tmp_path, monkeypatch):
    """1: Ann and Ben. 2: Ben. 3: Ben and somebody without a number. 4: Ben and a member whose row is gone."""
    from gatekeeper import approval
    path = tmp_path / "chats.db"
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
        CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, chat_identifier TEXT);
        CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
        INSERT INTO chat VALUES (1,'iMessage;+;chat1','chat1'), (3,'iMessage;+;chat3','chat3'), (4,'iMessage;+;chat4','chat4');
        INSERT INTO chat_handle_join VALUES (1,1), (1,2), (2,2), (3,2), (3,3), (4,2), (4,9);
    """)
    con.executemany("INSERT INTO handle VALUES (?,?)", [(1, ANN), (2, BEN), (3, "urn:biz:demo")])
    con.execute("INSERT INTO chat VALUES (2,?,?)", (f"iMessage;-;{BEN}", BEN))
    con.commit()
    con.close()
    monkeypatch.setattr(approval, "CHAT_DB", str(path))
    return path


@pytest.fixture
def shared(tmp_path):
    from gatekeeper import stoplist
    path = tmp_path / "stop.jsonl"
    stoplist.new(path)
    return path


def cli(*args, **env):
    return subprocess.run([sys.executable, "-m", "gatekeeper.stoplist", *map(str, args)], cwd=ROOT, capture_output=True, text=True,
                          timeout=30, env={**os.environ, **{k: str(v) for k, v in env.items()}})


def open_gate(folder, **settings):
    folder.mkdir(exist_ok=True)
    return make(folder, require_consent=False, templates=["hi"], **settings)


def plain(gk, to, service="sms"):
    return gk.before("terminal", {"command": f"imsg send --service {service} --to '{to}' --text hi"})


def stop_from(gk, who):
    return gk.inbound(platform="sms", source={"user_id": who, "chat_id": who, "chat_type": "dm"}, message_id="m", text="STOP")


# ---- a STOP is saved here first, then shared ---------------------------------------------------

def test_a_stop_is_kept_when_the_shared_list_is_missing(tmp_path):
    path = tmp_path / "stop.jsonl"
    gk = open_gate(tmp_path / "a", stop_list=str(path))
    assert stop_from(gk, ANN) == {"action": "handled"}
    assert plain(gk, BEN)["action"] == "block"
    after_restart = open_gate(tmp_path / "a")
    assert "suppressed" in plain(after_restart, ANN)["message"]


def test_a_missed_share_is_made_up_as_soon_as_the_list_is_back(tmp_path):
    from gatekeeper import stoplist
    path = tmp_path / "stop.jsonl"
    stop_from(open_gate(tmp_path / "a", stop_list=str(path)), ANN)
    after_restart = open_gate(tmp_path / "a", stop_list=str(path))
    assert plain(after_restart, BEN)["action"] == "block"
    stoplist.new(path)
    assert plain(after_restart, BEN)["action"] != "block"
    assert stoplist.check(path, ANN) is True and stoplist.check(path, BEN) is False


def test_nothing_goes_while_a_stop_is_not_on_the_shared_list_yet(tmp_path, shared):
    gk = open_gate(tmp_path / "a", stop_list=str(shared))
    shared.chmod(0o400)
    if os.access(shared, os.W_OK):
        pytest.skip("running as a user who can write anything")
    assert plain(gk, CAT)["action"] != "block"  # nothing to add, so reading is enough
    stop_from(gk, ANN)
    assert "STOP list" in plain(gk, BEN)["message"]


def test_one_unreadable_sender_id_does_not_lose_the_other(tmp_path, shared):
    from gatekeeper import stoplist
    gk = open_gate(tmp_path / "a", stop_list=str(shared))
    gk.inbound(platform="sms", source={"user_id": "not an id", "chat_id": ANN, "chat_type": "dm"}, message_id="m", text="STOP")
    assert stoplist.check(shared, ANN) is True
    assert plain(gk, BEN)["action"] == "block"  # somebody said STOP and we don't know who


def test_the_shared_list_gets_the_stop_when_this_profile_cannot_save_it(tmp_path, shared):
    from gatekeeper import stoplist
    gk = open_gate(tmp_path / "a", stop_list=str(shared))
    gk.ledger.connect = lambda: (_ for _ in ()).throw(OSError("disk full"))
    stop_from(gk, ANN)
    assert stoplist.check(shared, ANN) is True and gk.unhealthy.is_set()


def test_the_owner_is_told_when_the_shared_list_did_not_get_it(tmp_path):
    gk = open_gate(tmp_path / "a", stop_list=str(tmp_path / "none.jsonl"))
    said = gk.command(f"optout {ANN}", platform="cli")
    assert "this profile" in said and "shared" in said and "recipient suppressed" not in said
    assert "suppressed" in plain(open_gate(tmp_path / "a"), ANN)["message"]


@pytest.mark.parametrize("who", ["chat:1", "chat-id:1", "CHAT-ID:1", "'Ann <a>'", "'ann ben'", "''", "a@example.com,b@example.com"])
def test_the_owner_is_never_told_somebody_is_stopped_when_nobody_is(tmp_path, who):
    gk = open_gate(tmp_path / "a")
    said = gk.command(f"optout {who}", platform="cli")
    assert "suppressed" not in said.split("Usage")[0].replace("Nobody was suppressed", "")
    assert "suppressed: 0" in gk.command("", platform="cli")


def test_a_number_written_with_dots_is_stopped_in_every_form(tmp_path):
    gk = open_gate(tmp_path / "a")
    gk.command("optout 202.555.0100", platform="cli")
    for form in (ANN, ANN[1:], ANN[2:], "202-555-0100"):
        assert "suppressed" in plain(gk, form)["message"], form


# ---- what the check says -----------------------------------------------------------------------

@pytest.mark.parametrize("who", [ANN, ANN[1:], ANN[2:], "(202) 555-0100", "+1.202.555.0100", ANN_MAIL, ANN_MAIL.upper(), "chat-id:1",
                                 "chat-guid:iMessage;+;chat1", "chat-identifier:chat1", "telegram:12345"])
def test_the_check_says_stop(shared, chat_db, who):
    for person in (ANN, ANN_MAIL, "telegram:12345"):
        assert cli("add", shared, person).returncode == 0
    assert cli("check", shared, who, GATEKEEPER_CHAT_DB=chat_db).returncode == 3


UNSURE = ["chat:1", "CHAT-ID:1", "Chat-Id:1", "chat-id: 1", "chat-id:1_0", "chat-id:", "chat-id:99", "chat-id:3", "chat-id:4", "", " ",
          f"{ANN} and Ben", f"{BEN_MAIL} {ANN_MAIL}", f"{BEN_MAIL},{ANN_MAIL}", f"Ann <{ANN}>", f"Ann <{ANN_MAIL}>",
          ANN[1:] + "@s.whatsapp.net", ANN[1:] + "@c.us", "12345@lid", "12345@g.us", "whatsapp:12345", "@ann_demo", "ann_demo",
          "555-0100", "telegram:-10012", "telegram:@ann", "telegram:12345", "TELEGRAM:12345", "signal:" + ANN, "tel:" + ANN, "--help"]


@pytest.mark.parametrize("who", UNSURE)
def test_the_check_never_says_ok_when_it_is_not_sure(shared, chat_db, who):
    done = cli("check", shared, who, GATEKEEPER_CHAT_DB=chat_db)
    assert done.returncode == 2 and "ok" not in done.stdout.split(), (who, done.stdout)
    assert cli("check", shared, BEN, who, GATEKEEPER_CHAT_DB=chat_db).returncode == 2


@pytest.mark.parametrize("who", [BEN, BEN[2:], BEN_MAIL, "chat-id:2", "+44 20 7946 0100"])
def test_the_check_says_ok_for_somebody_it_knows(shared, chat_db, who):
    assert cli("add", shared, ANN).returncode == 0
    done = cli("check", shared, who, GATEKEEPER_CHAT_DB=chat_db)
    assert (done.returncode, done.stdout) == (0, "ok\n")


@pytest.mark.parametrize("who", ["chat-id:1", "chat:1", "", f"Ann <{ANN}>", "ann_demo", "555-0100", ANN[1:] + "@s.whatsapp.net"])
def test_add_never_says_added_for_a_line_that_matches_nobody(shared, who):
    done = cli("add", shared, who)
    assert done.returncode == 2 and "Added" not in done.stdout and shared.read_text() == ""


def test_a_chat_with_a_member_nobody_can_name_is_not_released(chat_db):
    from gatekeeper.approval import BindingError
    assert key_of({"command": "imsg send --chat-id 1 --text hi"})
    for chat in ("3", "4", "1_0"):
        with pytest.raises(BindingError):
            key_of({"command": f"imsg send --chat-id {chat} --text hi"})


@pytest.mark.parametrize("to", ["@s.whatsapp.net", ":7@s.whatsapp.net", "@c.us", "@sms.example.com"])
def test_stop_on_a_number_covers_an_address_made_from_it(tmp_path, to):
    gk = open_gate(tmp_path / "a")
    gk.command(f"optout {ANN}", platform="cli")
    out = gk.before("terminal", {"command": f"hermes send --to whatsapp:{ANN[1:]}{to} hi"})
    assert out["action"] == "block" and "suppressed" in out["message"]


# ---- STOPs a profile held before the list was switched on ----------------------------------------

def test_export_copies_a_profiles_stops_once(tmp_path, shared):
    gk = open_gate(tmp_path / "a")
    for who in (ANN, ANN_MAIL):
        gk.command(f"optout {who}", platform="cli")
    first = cli("export", shared, tmp_path / "a" / "state.db")
    assert first.returncode == 0 and "2" in first.stdout
    assert cli("check", shared, ANN[2:]).returncode == 3 and cli("check", shared, ANN_MAIL).returncode == 3
    assert cli("check", shared, BEN).returncode == 0
    size = shared.stat().st_size
    assert cli("export", shared, tmp_path / "a" / "state.db").returncode == 0 and shared.stat().st_size == size


def test_export_says_so_when_it_cannot_read_a_profile(tmp_path, shared):
    (tmp_path / "bad.db").write_text("not a database, only text that is long enough to be looked at")
    for path in (tmp_path / "none.db", tmp_path / "bad.db", tmp_path):
        done = cli("export", shared, path)
        assert done.returncode == 2 and "can't" in done.stderr
    assert not (tmp_path / "none.db").exists()


def test_old_stops_reach_the_shared_list_by_themselves(tmp_path, shared):
    from gatekeeper import stoplist
    open_gate(tmp_path / "a").command(f"optout {ANN}", platform="cli")
    assert plain(open_gate(tmp_path / "a", stop_list=str(shared)), BEN)["action"] != "block"
    assert stoplist.check(shared, ANN) is True
    assert "suppressed" in plain(open_gate(tmp_path / "b", stop_list=str(shared)), ANN)["message"]


# ---- the message names the list ------------------------------------------------------------------

@pytest.mark.parametrize("broken", ["missing", "garbage", "folder", "pipe"])
def test_a_damaged_list_is_named(tmp_path, shared, broken):
    ledger = tmp_path / "approvals.jsonl"
    gk = open_gate(tmp_path, stop_list=str(shared), approvals_ledger=str(ledger))
    command = f"imsg send --to {BEN} --text hi"
    ledger_rows(ledger, ask("ASK-000000aa", key_of({"command": command})), verdict("ASK-000000aa"))
    shared.unlink()
    if broken == "garbage":
        shared.write_text("nonsense\n")
    elif broken == "folder":
        shared.mkdir()
    elif broken == "pipe":
        os.mkfifo(shared)
    for out in (plain(gk, BEN), gk.before("terminal", {"command": command})):
        assert out["action"] == "block" and "STOP list" in out["message"] and "stop_list" in out["message"]
        assert "ask the approver" not in out["message"]


@pytest.mark.parametrize("line", ['{"ids": "abc"}', '{"ids": [1]}', '{"ids": []}', "[]", '"x"', "[" * 5000, '{"ids": ["xyz"]}'])
def test_a_line_that_is_not_a_stop_is_damage(shared, line):
    shared.write_text(line + "\n")
    assert cli("check", shared, BEN).returncode == 2


# ---- the door ------------------------------------------------------------------------------------

@pytest.mark.parametrize("to", [ANN[1:] + "@s.whatsapp.net", ANN[1:] + "@c.us", "12345@lid", "12345@g.us", ANN[1:] + ":7@s.whatsapp.net"])
def test_the_door_refuses_a_chat_service_address(tmp_path, to):
    w = World(tmp_path)
    out = w.ask(to=to)
    assert out["status"] == "refused" and "number" in out["reason"] and not w.told.exists()


def test_the_door_takes_a_stop_for_an_address_made_from_a_number(tmp_path):
    w = World(tmp_path)
    w.door.stop(ANN[1:] + "@s.whatsapp.net")
    assert "STOP" in w.ask(to=ANN)["reason"]


# ---- the owner's answer, checked here too ----------------------------------------------------------

@pytest.mark.parametrize("quote,goes", [
    ("yes ASK-000000aa", True), ("Yes, ask-000000AA.", True), ("yes ASK-000000aa\nno ASK-000000bb", True),
    ("yes", False), ("yes ASK-000000bb", False), ("no ASK-000000aa", False), ("yes ASK-000000aa but wait", False),
    ("yes ASK-000000aa\nno ASK-000000aa", False), ("yes ASK-000000aa\nhold on", False), ("", False)])
def test_the_owners_yes_has_to_name_the_ask(tmp_path, quote, goes):
    from test_sends_approval import NOW
    ledger = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(ledger))
    args = {"command": f"imsg send --to {BEN} --text hi"}
    ledger_rows(ledger, ask("ASK-000000aa", key_of(args)), verdict("ASK-000000aa", v="forward"),
                {"row": "owner_answer", "ask_id": "ASK-000000aa", "verdict": "approve", "by": "owner", "quote": quote, "t": NOW.timestamp() - 5})
    assert (gk.before("terminal", args) is None) is goes


def test_one_link_covers_the_topics_of_a_group(tmp_path):
    ledger = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(ledger))
    args = {"command": "hermes send -t telegram:-10099:17 hi"}
    ledger_rows(ledger, ask("ASK-000000aa", key_of(args)), verdict("ASK-000000aa"))
    assert "unmatched_recipient" in gk.before("terminal", args)["message"]
    gk.command("link telegram:-10099 nobody", platform="cli")
    assert gk.before("terminal", args) is None


def test_the_list_holds_no_numbers(shared):
    cli("add", shared, ANN)
    row = json.loads(shared.read_text())
    assert ANN[2:] not in shared.read_text() and row["source"] == "owner"
