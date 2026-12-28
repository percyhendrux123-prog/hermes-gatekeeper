"""A STOP is kept under a number or email. A chat handle has to be matched to a person first."""
import pytest

from test_sends_approval import ask, key_of, ledger_rows, make, verdict

P = "+1" + "555" + "555" + "0100"


def approved(tmp_path, command):
    """A gate with a signed, unused approval for exactly this command."""
    ledger = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(ledger))
    args = {"command": command}
    ledger_rows(ledger, ask("ASK-000000aa", key_of(args)), verdict("ASK-000000aa"))
    return gk, args


def test_a_handle_nobody_matched_to_a_person_is_held(tmp_path):
    gk, args = approved(tmp_path, "hermes send -t @bob_demo 'hi'")
    out = gk.before("terminal", args)
    assert out["action"] == "block" and "unmatched_recipient" in out["message"]
    assert "linked" in gk.command(f"link @bob_demo {P}", platform="cli")
    assert gk.before("terminal", args) is None


@pytest.mark.parametrize("first", ["link", "stop"])
def test_stop_on_a_number_covers_the_linked_handle(tmp_path, first):
    gk, args = approved(tmp_path, "hermes send -t telegram:@bob_demo 'hi'")
    steps = [f"link @bob_demo {P[2:]}", f"optout {P}"]
    for step in steps if first == "link" else steps[::-1]:
        gk.command(step, platform="cli")
    out = gk.before("terminal", args)
    assert out["action"] == "block" and "suppressed" in out["message"]


def test_a_group_the_owner_vouched_for_passes(tmp_path):
    gk, args = approved(tmp_path, "hermes send -t telegram:-1009999 'hi'")
    assert gk.before("terminal", args)["action"] == "block"
    gk.command("link telegram:-1009999 nobody", platform="cli")
    assert gk.before("terminal", args) is None


def test_only_the_local_owner_can_link(tmp_path):
    gk, args = approved(tmp_path, "hermes send -t @bob_demo 'hi'")
    assert "Only the local owner" in gk.command("link @bob_demo nobody", platform="telegram")
    assert gk.before("terminal", args)["action"] == "block"


@pytest.mark.parametrize("command", [
    "gws gmail +reply-all --message-id m1 --body 'call 555 555 0100 now'",
    "gws gmail users drafts send --json '{\"id\":\"r1\"}'",
    "hermes send 'call me at 555-555-0100'",
])
def test_a_send_that_names_nobody_cannot_be_released(tmp_path, command):
    gk, args = approved(tmp_path, command)
    out = gk.before("terminal", args)
    assert out["action"] == "block" and "names no recipient" in out["message"]


@pytest.mark.parametrize("written", ["+1_555_555_0100", "+1/555/555/0100",
                                     "+\u0661\u0665\u0665\u0665\u0665\u0665\u0665\u0660\u0661\u0660\u0660"])
def test_stop_sees_odd_number_forms(tmp_path, written):
    gk, args = approved(tmp_path, f"imsg send --to {written} --text hi")
    gk.command(f"optout {P}", platform="cli")
    out = gk.before("terminal", args)
    assert out["action"] == "block" and "suppressed" in out["message"]
