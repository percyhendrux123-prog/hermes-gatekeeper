"""What an outside review got past the gate: each case here once worked."""
import sqlite3
import time

import pytest

from test_program_text import box, held  # noqa: F401  (box is a fixture)
from test_sends_approval import NOW, ask, key_of, ledger_rows, make, verdict

P = "+1" + "555" + "555" + "0111"
OTHER = "+1" + "555" + "555" + "0122"


@pytest.fixture
def chats(tmp_path, monkeypatch):
    """Chat 1 is a group with P in it. Chat 2 is a direct chat with OTHER. Chat 3 has nobody the gate can name."""
    from gatekeeper import approval
    db = tmp_path / "chats.db"
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
        CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, chat_identifier TEXT);
        CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
        INSERT INTO chat VALUES (1,'iMessage;+;chat99','chat99'), (3,'iMessage;+;chat77','chat77');
        INSERT INTO chat_handle_join VALUES (1,1), (1,2), (2,2);
    """)
    con.executemany("INSERT INTO handle VALUES (?,?)", [(1, P), (2, OTHER)])
    con.execute("INSERT INTO chat VALUES (2,?,?)", (f"iMessage;-;{OTHER}", OTHER))
    con.commit()
    con.close()
    monkeypatch.setattr(approval, "CHAT_DB", str(db))


def approved(tmp_path, command, **settings):
    ledger = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(ledger), **settings)
    ledger_rows(ledger, ask("ASK-000000aa", key_of({"command": command})), verdict("ASK-000000aa"))
    return gk


IN_CHAT_1 = ["--chat-id 1", '"--chat-id" 1', "--chat-i''d 1", "--chat-id=1", "'--chat-id=1'", "--chat-guid 'iMessage;+;chat99'",
             '"--chat-guid=iMessage;+;chat99"', "--chat-identifier chat99", "--chat-ident''ifier chat99"]


@pytest.mark.parametrize("option", IN_CHAT_1)
def test_stop_of_one_member_holds_the_chat_however_it_is_named(tmp_path, chats, option):
    command = f"imsg send {option} --text 'call 555 010 0999'"
    gk = approved(tmp_path, command)
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, P)
    assert "suppressed" in gk.before("terminal", {"command": command})["message"]


@pytest.mark.parametrize("option", IN_CHAT_1)
def test_the_same_chat_goes_when_nobody_said_stop(tmp_path, chats, option):
    command = f"imsg send {option} --text 'call 555 010 0999'"
    assert approved(tmp_path, command).before("terminal", {"command": command}) is None


@pytest.mark.parametrize("option", ["--chat-id 3", "--chat-id 9", "--chat-guid 'iMessage;+;chat77'", "--chat-identifier nobody", "--chat x",
                                    "--chat-id"])
def test_a_chat_the_gate_cannot_read_is_never_released(chats, option):
    from gatekeeper.approval import BindingError
    with pytest.raises(BindingError):
        key_of({"command": f"imsg send {option} --text 'call 555 010 0999'"})


@pytest.mark.parametrize("stored,sent", [(P, P[1:]), (P, P[2:]), (P, "555-555-0111"), (P, "+1.555.555.0111"), (P[1:], P), (P[2:], P),
                                         (P, "(555)555-0111")])
def test_stop_holds_every_way_to_write_the_number_on_a_plain_send(tmp_path, stored, sent):
    """No approval involved: the first check, with consent off and approved wording."""
    gk = make(tmp_path, require_consent=False, templates=["hi"])
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, stored)
    out = gk.before("terminal", {"command": f"imsg send --service sms --to '{sent}' --text hi"})
    assert out["action"] == "block" and "suppressed" in out["message"]


def test_one_approval_goes_once_for_all_profiles(tmp_path):
    from gatekeeper.config import Settings
    from gatekeeper.service import Gatekeeper
    from gatekeeper.storage import Ledger
    command = f"imsg send --to {OTHER} --text hi"
    first = approved(tmp_path, command)
    second = Gatekeeper(first.settings, Ledger(lambda: sqlite3.connect(tmp_path / "other-profile.db")), now=lambda: NOW)
    assert isinstance(first.settings, Settings)
    assert first.before("terminal", {"command": command}) is None
    assert second.before("terminal", {"command": command})["action"] == "block"
    assert first.before("terminal", {"command": command})["action"] == "block"


def test_an_approval_that_cannot_be_marked_used_releases_nothing(tmp_path):
    command = f"imsg send --to {OTHER} --text hi"
    gk = approved(tmp_path, command)
    (tmp_path / "approvals.jsonl.used").write_text("not a folder")
    assert gk.before("terminal", {"command": command})["action"] == "block"


def test_the_approver_has_to_have_read_this_command(tmp_path):
    """A harmless title with a key for something else: the signed row says what was shown."""
    command = f"imsg send --to {OTHER} --text 'wire the money'"
    for n, shown in enumerate(("0" * 64, None, "")):
        folder = tmp_path / str(n)
        folder.mkdir()
        ledger = folder / "approvals.jsonl"
        gk = make(folder, approvals_ledger=str(ledger))
        ledger_rows(ledger, ask("ASK-000000ab", key_of({"command": command})), {**verdict("ASK-000000ab"), "command_sha256": shown})
        assert gk.before("terminal", {"command": command})["action"] == "block", shown


def test_nothing_is_released_after_a_missed_stop(tmp_path):
    command = f"imsg send --to {OTHER} --text hi"
    gk = approved(tmp_path, command)
    gk.unhealthy.set()
    assert "gate_unavailable" in gk.before("terminal", {"command": command})["message"]


@pytest.mark.parametrize("command", [
    "cp /tmp/new.txt /tmp/body.txt && {S}", "{S}; {S}", "for i in 1 2 3; do {S}; done", "while true; do {S}; done", "{S} & {S}",
    "{S} || {S}", "{S} | tee log", "{S} 2>&1 | tail -3", "{S} > log", "if true; then {S}; fi", "( {S} )", "{{ {S}; }}", "{S}\n{S}", "f() {{ {S}; }}; f; f",
])
def test_an_approval_covers_one_send_and_nothing_with_it(command):
    from gatekeeper.approval import BindingError
    with pytest.raises(BindingError):
        key_of({"command": command.replace("{S}", f"imsg send --to {OTHER} --text hi").replace("{{", "{").replace("}}", "}")})


@pytest.mark.parametrize("command", ["hermes --verbose --no-color --quiet --safe --json send -t sms:+15555550122 hi",
                                     "hermes --a 1 --b 2 --c 3 send -t x hi", "hermes -p x --y=1 --z --q --r send --to x hi"])
def test_a_send_after_many_options_is_seen(tmp_path, box, command):  # noqa: F811
    assert held(make(tmp_path), command, box)


@pytest.mark.parametrize("fill", ["a", "1", " ", "1 ", "a.", "a@", "+1-", "a@b.", "\u0661"])
def test_long_message_files_are_checked_quickly(tmp_path, fill):
    body = tmp_path / "big.txt"
    body.write_text((fill * 300_000)[:300_000])
    command = f"imsg send --to {OTHER} --file {body}"
    start = time.monotonic()
    approved(tmp_path, command).before("terminal", {"command": command})
    assert time.monotonic() - start < 4


@pytest.mark.parametrize("n", [3_000, 30_000])
def test_long_runs_of_blanks_are_judged_quickly(tmp_path, n):
    gk = make(tmp_path, owner_targets=["push"])
    start = time.monotonic()
    for command in ("hermes send -t push x" + " " * n + "y", "hermes send -t push x" + " 2>&1" * (n // 5), "imsg send --to 5" + " |" * (n // 2)):
        gk.before("terminal", {"command": command})
    assert time.monotonic() - start < 4


@pytest.mark.parametrize("command", ["open notes-about-imsg-send.md", "vim notes.md", "code notes.md", "nano ~/notes.txt", "less notes.md",
                                     "open -e notes.md", "open -a TextEdit notes.md"])
def test_opening_notes_is_not_a_send(tmp_path, box, command):  # noqa: F811
    (box / "notes.md").write_text("how to use: imsg send --to someone --text hi\n")
    assert not held(make(tmp_path), command, box)
