"""The approval rows shared with front-desk: a no is final, and a standing approval covers only what the owner said yes to."""
from datetime import datetime, timedelta

import pytest

from people import BEN
from test_sends_approval import NOW, ask, key_of, ledger_rows, make, verdict

T = NOW.timestamp()
TODAY = datetime.fromtimestamp(T).date()
A, R = "ASK-000000aa", "ASK-000000bb"


def answer(ask_id, v="approve", t=T - 20, **over):
    return {"row": "owner_answer", "ask_id": ask_id, "verdict": v, "by": "owner", "quote": f"{'yes' if v == 'approve' else 'no'} {ask_id}", "t": t, **over}


def gate(tmp_path, command, *rows):
    ledger = tmp_path / "approvals.jsonl"
    args = {"command": command}
    gk = make(tmp_path, approvals_ledger=str(ledger))
    ledger_rows(ledger, ask(A, key_of(args)), *rows)
    return gk, args


SEND = f"imsg send --to {BEN} --text hi"


def test_the_contract_number():
    from gatekeeper.approval import APPROVALS_CONTRACT
    assert APPROVALS_CONTRACT == 2


@pytest.mark.parametrize("rows", [
    [verdict(A, "forward"), answer(A), answer(A, "refuse", T - 5)], [verdict(A, "forward"), answer(A, "refuse"), answer(A, t=T - 5)],
    [verdict(A), verdict(A, "refuse", t=T - 5)], [verdict(A), answer(A, "refuse", T - 5)], [verdict(A), verdict(A, "refuse", by="undo", t=T - 5)],
    [verdict(A, "refuse", by="helper"), verdict(A)]])
def test_a_no_is_final(tmp_path, rows):
    gk, args = gate(tmp_path, SEND, *rows)
    assert gk.before("terminal", args)["action"] == "block"


def test_a_no_nobody_signed_changes_nothing(tmp_path):
    gk, args = gate(tmp_path, SEND, verdict(A))
    ledger_rows(tmp_path / "approvals.jsonl", verdict(A, "refuse", t=T - 5), sign=False)
    assert gk.before("terminal", args) is None


def test_a_message_file_that_attaches_another_is_not_approved(tmp_path):
    from gatekeeper.approval import BindingError
    body = tmp_path / "m.txt"
    body.write_text("hello\nMEDIA:/etc/hosts\n")
    for command in (f"hermes send --to telegram:-100 --file {body}", f'imsg send --to {BEN} --text "$(cat {body})"'):
        with pytest.raises(BindingError, match="MEDIA"):
            key_of({"command": command})


# ---- standing approvals --------------------------------------------------------------------------

def standing(tmp_path, *, command=None, rule=None, seen=None, answered=None, row=None, extra=(), sign_rule=True, file_text="hello"):
    """A gate where the owner said yes to a rule and one ask was let through under it."""
    from gatekeeper.approval import standing_sha256
    body = tmp_path / "m.txt"
    body.write_text(file_text)
    command = (command or "hermes send --to telegram:-100 --file {f}").replace("{f}", str(body))
    said = {"standing": "S-1", "name": "weekly note", "class": "send", "command": ["hermes", "send", "--to", "telegram:-100", "--file", "<file>"],
            "from": ["default"], "per_day": 1, "ends": str(TODAY), "his_words": "ok", "said_on": str(TODAY), **(rule or {})}
    ledger = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(ledger))
    gk.command("link telegram:-100 nobody", platform="cli")
    if sign_rule is not None:
        ledger_rows(ledger, answer(R, **{"t": T - 90_000, "class": "rules", "standing": seen or said, "standing_sha256": standing_sha256(said), **(answered or {})}),
                    sign=sign_rule)
    args = {"command": command}
    ledger_rows(ledger, ask(A, key_of(args), item=3), {**verdict(A, "standing", by="standing"), "standing": "S-1", "standing_ask": R,
                                                     "standing_sha256": standing_sha256(said), **(row or {})}, *extra)
    return gk, args


def test_a_send_that_fits_goes_once(tmp_path):
    gk, args = standing(tmp_path)
    assert gk.before("terminal", args) is None
    assert gk.before("terminal", args)["action"] == "block"


def test_a_text_slot_takes_any_words(tmp_path):
    gk, args = standing(tmp_path, command="hermes send --to telegram:-100 'any words at all'",
                        rule={"command": ["hermes", "send", "--to", "telegram:-100", "<text>"]})
    assert gk.before("terminal", args) is None


HELD = {
    "taken back": {"extra": [answer(R, "refuse", T - 5)]}, "this one refused": {"extra": [answer(A, "refuse", T - 5)]},
    "rule edited": {"seen": {"standing": "S-1", "class": "send", "command": ["hermes", "send"], "ends": str(TODAY)}},
    "hash of another rule in the row": {"row": {"standing_sha256": "0" * 64}}, "another number": {"row": {"standing": "S-2"}},
    "unsigned rule": {"sign_rule": False}, "no rule": {"sign_rule": None}, "rule ask not named": {"row": {"standing_ask": None}},
    "loose yes": {"answered": {"quote": "yes"}}, "not a rules ask": {"answered": {"class": "send"}}, "not his row": {"answered": {"by": "default"}},
    "verdict by somebody else": {"row": {"by": "default"}}, "rule for spending": {"rule": {"class": "spend"}},
    "run out": {"rule": {"ends": str(TODAY - timedelta(days=1))}}, "no end date": {"rule": {"ends": ""}},
    "older than a day": {"row": {"t": T - 100_000}}, "answered later": {"answered": {"t": T - 1}},
    "another recipient": {"command": "hermes send --to telegram:-200 --file {f}"}, "one extra word": {"command": "hermes send --to telegram:-100 --file {f} -q"},
    "one word less": {"rule": {"command": ["hermes", "send", "--to", "telegram:-100", "--file", "<file>", "-q"]}},
    "another option": {"command": "hermes send -t telegram:-100 --file {f}"},
    "a rule with no program": {"rule": {"command": ["<text>", "send", "--to", "telegram:-100", "--file", "<file>"]}},
    "a rule that is text": {"rule": {"command": "hermes send --to telegram:-100 --file <file>"}},
    "an option in the text slot": {"command": "hermes send --to telegram:-100 --quiet", "rule": {"command": ["hermes", "send", "--to", "telegram:-100", "<text>"]}},
    "changed file": {"row": {"files": {}}},
}


@pytest.mark.parametrize("name", HELD)
def test_a_standing_approval_covers_nothing_else(tmp_path, name):
    gk, args = standing(tmp_path, **HELD[name])
    assert gk.before("terminal", args)["action"] == "block"


def clock(minutes):
    """The rule's clock is this computer's own, so the hours are built around the test's NOW."""
    return (datetime.fromtimestamp(T) + timedelta(minutes=minutes)).strftime("%H:%M")


@pytest.mark.parametrize("hours,goes", [((-1, 1), True), ((0, 1), True), ((-2, -1), False), ((-1, 0), False), ((1, 2), False)])
def test_the_rules_hours_are_checked_when_the_send_goes(tmp_path, hours, goes):
    gk, args = standing(tmp_path, rule={"hours": "-".join(map(clock, hours))})
    assert (gk.before("terminal", args) is None) == goes


@pytest.mark.parametrize("hours", ["", "always", "8-21", "25:00-26:00", None, ["00:00", "23:59"], "00:00-23:59 "])
def test_hours_nobody_can_read_hold_the_send(tmp_path, hours):
    gk, args = standing(tmp_path, rule={"hours": hours})
    assert gk.before("terminal", args)["action"] == "block"


def test_a_standing_approval_waits_a_day_at_most(tmp_path):
    """Front-desk counts one that may still go; a longer wait here would let two go in one day."""
    from gatekeeper.config import Settings
    gk, args = standing(tmp_path, row={"t": T - 25 * 3600}, answered={"t": T - 26 * 3600})
    gk.settings = Settings.parse({"approvals_ledger": gk.settings.approvals_ledger, "approvals_key": gk.settings.approvals_key, "approval_ttl_hours": 168})
    assert gk.before("terminal", args)["action"] == "block"


def test_stop_beats_a_standing_approval(tmp_path):
    gk, args = standing(tmp_path, command=f"imsg send --to {BEN} --text hi", rule={"command": ["imsg", "send", "--to", BEN, "--text", "<text>"]})
    gk.command(f"optout {BEN}", platform="cli")
    assert "suppressed" in gk.before("terminal", args)["message"]


@pytest.mark.parametrize("path,fits", [("/a/b.txt", True), ("a.txt", False), ("/a/../b", False), ("/a b", False), ("-", False), ("$F", False)])
def test_the_file_slot_is_a_plain_path(path, fits):
    from gatekeeper.approval import fits_rule
    assert fits_rule(f"hermes send --file '{path}'", ["hermes", "send", "--file", "<file>"]) is fits
