"""H86 named tests: gws gmail sends are seen; send words that are only data are not sends."""
import base64
from email.message import EmailMessage
import json
import shlex

import pytest

from test_service import service, seed  # noqa: F401  (fixture re-export)


def raw_json(to="lead@example.com", cc="", body="Hello from the demo."):
    m = EmailMessage()
    m["To"], m["From"], m["Subject"] = to, "owner@example.org", "Demo"
    if cc:
        m["Cc"] = cc
    m.set_content(body)
    return json.dumps({"raw": base64.urlsafe_b64encode(m.as_bytes()).decode()})


# ---- gate 1: gws gmail sends are recognized -------------------------------------------

def test_h86_gws_users_messages_send_literal_json_is_inspected():
    from gatekeeper.classify import classify
    command = ("gws gmail users messages send --params '{\"userId\":\"me\"}' --json "
               + shlex.quote(raw_json(to="Lead <Lead@Example.com>", cc="b@example.net")))
    sends = classify("terminal", {"command": command})
    assert [(s.channel, s.recipient) for s in sends] == [("email", "lead@example.com"), ("email", "b@example.net")]
    assert sends[0].message.strip() == "Hello from the demo."


@pytest.mark.parametrize("command,recipients", [
    ("gws gmail +send --to a@example.com --subject Hi --body 'Demo body.'", ["a@example.com"]),
    ("/x/bin/gws gmail +send --to 'a@example.com,b@example.com' --bcc c@example.com --body 'Demo.'",
     ["a@example.com", "b@example.com", "c@example.com"]),
    ("gws gmail +forward --message-id 1a2b --to a@example.com", ["a@example.com"]),
])
def test_h86_gws_helper_sends_are_inspected(command, recipients):
    from gatekeeper.classify import classify
    assert [s.recipient for s in classify("terminal", {"command": command})] == recipients


@pytest.mark.parametrize("command", [
    # our real historical shapes: body hidden in an expansion or a file
    "gws gmail users messages send --params '{\"userId\":\"me\"}' --json \"$(cat body.json)\"",
    "cd /tmp/demo && gws gmail users messages send --params '{\"userId\":\"me\"}' --json \"$(cat b.json)\"",
    "gws gmail users messages send --params '{\"userId\":\"me\"}' --upload demo.eml --upload-content-type message/rfc822",
    "gws gmail users drafts send --params '{\"userId\":\"me\"}' --json '{\"id\":\"r1\"}'",
    "gws gmail +reply --message-id 1a2b --body 'Thanks.'",
    "gws gmail +reply-all --message-id 1a2b --body 'Thanks.'",
    "gws gmail +send --to a@example.com --body 'x' | tee out.log",
    "gws gmail +send --to a@example.com",
    "gws gmail +send --to not-an-address --body 'x'",
    "bash -c \"gws gmail +send --to a@example.com --body hi\"",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['gws','gmail','+send','--to','a@example.com','--body','x'])\nEOF",
])
def test_h86_gws_sends_that_hide_recipient_or_body_fail_closed(command):
    from gatekeeper.classify import classify, Uninspectable
    with pytest.raises(Uninspectable):
        classify("terminal", {"command": command})


@pytest.mark.parametrize("command", [
    "gws gmail users messages list --params '{\"userId\":\"me\",\"q\":\"in:sent\"}'",
    "gws gmail +triage --max 3",
    "gws gmail +send --help",
    "gws gmail +send --to a@example.com --body 'x' --dry-run",
    "gws gmail +send --to a@example.com --body 'x' --draft",
    "gws gmail users messages send --params '{\"userId\":\"me\"}' --upload a.eml --dry-run",
    "gws gmail users settings sendAs list --params '{\"userId\":\"me\"}'",
])
def test_h86_gws_reads_dry_runs_and_drafts_are_not_sends(command):
    from gatekeeper.classify import classify
    assert classify("terminal", {"command": command}) == []


def test_h86_gws_send_is_gated_by_suppression(service):
    seed(service)
    with service.ledger.transaction() as db:
        service.ledger.optout(db, "lead@example.com")
    result = service.before("terminal", {"command": "gws gmail +send --to lead@example.com --body 'Demo.'"},
                            tool_call_id="g1")
    assert result["action"] == "block" and "suppressed" in result["message"]


def test_h86_gws_send_without_consent_blocks(service):
    result = service.before("terminal", {"command": "gws gmail +send --to new@example.com --body 'Demo.'"},
                            tool_call_id="g2")
    assert result["action"] == "block" and "no_consent" in result["message"]


# ---- gate 3: match actions, not words in the text ---------------------------------------

@pytest.mark.parametrize("command", [
    "grep -n \"imsg send\" ~/notes.md",
    "rg 'hermes send' -n .",
    "imsg send --help",
    "imsg send --help 2>&1 | head -20",
    "hermes kanban comment t_1 \"next: imsg send --to +1-555-0100 --text hi after approval\"",
    "git commit -m \"gate: hermes send now checked\"",
    "cat > note.md <<'EOF'\nRun imsg send --service sms --to +1-555-0100 --text hi later.\nEOF",
    "echo 'use gws gmail +send for outreach' >> plan.txt",
    "git commit -m \"$(cat <<'EOF'\ndocs: imsg send example\nEOF\n)\"",
    "sed -n '1,40p' a813_followup_send.sh; grep -c 'gws gmail users messages send' log.txt",
    "# imsg send --to +1-555-0100 --text hi\nls",
    # ssh to a remote python reading code from stdin: code rule (mention + exec primitive)
    "ssh -o BatchMode=yes mini 'python3 -' <<'EOF'\nimport re\nfor m in re.finditer(r'(imsg send|osascript)', t): print(m)\nEOF",
    # the heredoc belongs to python3, not to the xargs earlier on the line
    "ssh mini 'f=$(grep -rl x s | xargs ls -t | head -1); python3 - \"$f\" <<EOF\nimport re\nre.findall(r\"imsg send\", t)\nEOF'",
])
def test_h86_text_that_only_mentions_a_send_is_not_a_send(command):
    from gatekeeper.classify import classify
    assert classify("terminal", {"command": command}) == []


@pytest.mark.parametrize("command", [
    "cd /tmp && imsg send --service sms --to +1-555-0100 --text hi",
    "sh -c 'hermes send --to sms:+1-555-0100 demo'",
    "ssh mini \"imsg send --service sms --to +1-555-0100 --text hi\"",
    "bash <<'EOF'\nimsg send --service sms --to +1-555-0100 --text hi\nEOF",
    "python3 - <<'EOF'\nimport os; os.system('imsg send --service sms --to +1-555-0100 --text hi')\nEOF",
    "echo \"$(imsg send --service sms --to +1-555-0100 --text hi)\"",
    "printf 1 | xargs -I{} imsg send --service sms --to +1-555-0100 --text {}",
    "nice -n 10 hermes send --to sms:+1-555-0100 demo",
    "ssh mini 'python3 -' <<'EOF'\nimport subprocess\nsubprocess.run(['imsg','send','--to','+1-555-0100','--text','hi'])\nEOF",
    "ssh mini <<'EOF'\nimsg send --service sms --to +1-555-0100 --text hi\nEOF",
    "ssh mini 'python3 - <<EOF\nimport subprocess\nsubprocess.run([\"imsg\",\"send\",\"--to\",\"+1-555-0100\",\"--text\",\"hi\"])\nEOF'",
    "ssh mini 'cd /tmp; bash <<EOF\nimsg send --service sms --to +1-555-0100 --text hi\nEOF'",
])
def test_h86_real_sends_in_any_position_still_fail_closed(command):
    from gatekeeper.classify import classify, Uninspectable
    with pytest.raises(Uninspectable):
        classify("terminal", {"command": command})
