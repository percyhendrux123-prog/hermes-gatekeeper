"""Held sends go once on an approver verdict, unapproved ones stay blocked;
Python that only mentions a send is not a send.

Run: pytest -q tests/test_sends_approval.py
"""
import base64
import json
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

NOW = datetime(2026, 1, 1, 16, tzinfo=timezone.utc)


SIGN_KEY = b"k" * 32 + b"fake-test-key"


def keyfile(directory):
    import os
    path = directory / "approvals.key"
    if not path.exists():
        path.write_bytes(SIGN_KEY)
        os.chmod(path, 0o600)
    return path


def make(tmp_path, **settings):
    from gatekeeper.config import Settings
    from gatekeeper.service import Gatekeeper
    from gatekeeper.storage import Ledger
    if settings.get("approvals_ledger"):
        settings.setdefault("approvals_key", str(keyfile(tmp_path)))
    ledger = Ledger(lambda: sqlite3.connect(tmp_path / "state.db", timeout=10))
    return Gatekeeper(Settings.parse(settings), ledger, now=lambda: NOW)


def ledger_rows(path, *rows, sign=True):
    """Append rows the way front-desk does: a verdict copies the ask's send_keys, class, from and
    owner_item, and verdict/answer rows are signed with the ledger key."""
    from gatekeeper.approval import signature
    asks = {}
    with open(path, "a", encoding="utf-8") as f:
        for r in rows:
            r = dict(r)
            if r["row"] == "ask":
                asks.setdefault(r["ask_id"], r)
            elif r["row"] == "verdict" and r["ask_id"] in asks:
                a = asks[r["ask_id"]]
                r.setdefault("send_keys", [e for e in a.get("evidence") or [] if e.startswith("send_key:")])
                r.setdefault("class", a.get("class"))
                r.setdefault("owner_item", a.get("owner_item"))
            if sign and r["row"] in {"verdict", "owner_answer"}:
                r["sig"] = signature(r, SIGN_KEY)
            f.write(json.dumps(r) + "\n")


def ask(ask_id, key, frm="helper", item=None):
    return {"row": "ask", "ask_id": ask_id, "from": frm, "class": "send", "target": "x", "title": "t",
            "evidence": [f"send_key:{key}"], "owner_item": item, "t": NOW.timestamp() - 60}


def verdict(ask_id, v="approve", by="default", t=None, frm="helper"):
    return {"row": "verdict", "ask_id": ask_id, "verdict": v, "by": by, "from": frm, "gate_rule": "v3 line",
            "t": NOW.timestamp() - 30 if t is None else t}




def _mail_file():
    """A Gmail body file with a made-up recipient inside its raw message."""
    raw = base64.urlsafe_b64encode(b"To: demo@example.com\r\nSubject: Demo\r\n\r\nDemo notice.").decode()
    path = Path(tempfile.mkdtemp(prefix="gk-body-")) / "mail.json"
    path.write_text(json.dumps({"raw": raw}))
    return path


MAIL = _mail_file()
UNINSPECTABLE = {"command": "gws gmail users messages send --params '{\"userId\":\"me\"}' --json \"$(cat " + str(MAIL) + ")\""}


def key_of(args):
    from gatekeeper.approval import send_key
    return send_key("terminal", args)


# ---- 1. the replay's false holds are gone (Python judged by its calls) -------------------------

@pytest.mark.parametrize("command", [
    # a cron prompt edited over ssh: the prompt text mentions a send; the call is `hermes cron edit`
    "ssh -o BatchMode=yes me@host 'python3 -' <<'EOF'\nimport subprocess, os\n"
    "add = ' then try one imsg send to report.'\n"
    "subprocess.run([os.path.expanduser('~/.local/bin/hermes'), 'cron', 'edit', 'abc', '--prompt', add])\nEOF",
    # a probe that loads a module and prints what a scanner says about a send string
    "python3 -c \"\nimport importlib.util\ns=importlib.util.spec_from_file_location('m','x.py');m=importlib.util.module_from_spec(s);"
    "s.loader.exec_module(m)\nc='python3 -c \\\"import subprocess; subprocess.run([\\'imsg\\',\\'send\\'])\\\"'\nprint(c)\n\"",
    # a test probe that runs a generated script file with sys.executable (scripts are not followed)
    "python3 - <<'EOF'\nimport subprocess, sys\np='/tmp/x.py'\nb=b'pre_tool_call(\"terminal\",{\"command\":\"imsg send x\"})'\n"
    "r=subprocess.run([sys.executable,p],capture_output=True)\nEOF",
    # editing a test file whose text holds send commands
    "python3 - <<'EOF'\np='tests/t.py'; s=open(p).read()\na='''    \"imsg send --to +15550100 --text hi\",'''\n"
    "s=s.replace(a,a+'x'); open(p,'w').write(s)\nEOF",
    # asyncio.run / app.run are not process starts
    "python3 - <<'EOF'\nimport asyncio\nasyncio.run(main('imsg send --to x --text y'))\nEOF",
])
def test_python_mentions_are_not_sends(command):
    from gatekeeper.classify import classify
    assert classify("terminal", {"command": command}) == []


@pytest.mark.parametrize("command", [
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['imsg','send','--to','+15550100','--text','hi'])\nEOF",
    "python3 -c \"import os; os.system('imsg send --to +15550100 --text hi')\"",
    "python3 - <<'EOF'\nimport subprocess\ncmd = ['imsg', 'send', '--to', x]  # imsg send\nsubprocess.run(cmd)\nEOF",
    "python3 - <<'EOF'\nimport subprocess, os\nsubprocess.run([os.path.expanduser('~/.local/bin/hermes'), 'send', '-t', 'push', 'x'])\nEOF",
    "python3 - <<'EOF'\nimport os\nos.execvp('imsg', ['imsg', 'send', '--to', '+15550100', '--text', 'hi'])\nEOF",
    "python3 - <<'EOF'\nexec(\"import subprocess; subprocess.run(['imsg','send','--to','x'])\")\nEOF",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(f\"gws gmail +send --to {who} --body hi\", shell=True)\nEOF",
    "ssh h 'python3 -' <<'EOF'\nimport subprocess\nsubprocess.run(['hermes','send','-t','telegram','x'])\nEOF",
])
def test_python_that_runs_a_send_is_still_held(command):
    from gatekeeper.classify import classify, Uninspectable
    with pytest.raises(Uninspectable):
        classify("terminal", {"command": command})


# ---- 2. approval path ---------------------------------------------------------------------------

def test_unapproved_send_blocks_and_says_how_to_ask(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    d = gk.before("terminal", UNINSPECTABLE)
    assert d["action"] == "block"
    assert "send_key:" + key_of(UNINSPECTABLE) in d["message"] and "front_desk_escalate" in d["message"]


def test_approved_send_goes_once(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    ledger_rows(led, ask("ASK-00000001", key_of(UNINSPECTABLE)), verdict("ASK-00000001"))
    assert gk.before("terminal", UNINSPECTABLE) is None
    again = gk.before("terminal", UNINSPECTABLE)
    assert again["action"] == "block"  # one approval = one execution
    with gk.ledger.transaction() as db:
        assert db.execute("select count(*) from approval_uses").fetchone()[0] == 1
        assert db.execute("select rule from decisions where outcome='pass'").fetchone()[0] == "approved:ASK-00000001"


def test_approved_send_without_a_recipient_stays_blocked(tmp_path):
    """STOP can't be checked for a send that names nobody, so an approval doesn't release it."""
    args = {"command": "gws gmail +reply --message-id abc123 --body hi"}
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    ledger_rows(led, ask("ASK-000000f1", key_of(args)), verdict("ASK-000000f1"))
    out = gk.before("terminal", args)
    assert out["action"] == "block" and "names no recipient" in out["message"]


def test_ask_command_setting_replaces_the_tool_name_in_the_hint(tmp_path):
    gk = make(tmp_path, approvals_ledger=str(tmp_path / "a.jsonl"), ask_command="python3 ~/ask.py")
    message = gk.before("terminal", UNINSPECTABLE)["message"]
    assert "run python3 ~/ask.py --class send" in message and "front_desk_escalate" not in message


@pytest.mark.parametrize("rows", [
    [ask("ASK-00000002", "KEY"), verdict("ASK-00000002", v="refuse")],                          # refused
    [ask("ASK-00000003", "KEY", frm="default"), verdict("ASK-00000003", frm="default")],       # its own ask
    [ask("ASK-00000004", "KEY"), verdict("ASK-00000004", by="helper")],                          # wrong approver
    [ask("ASK-00000005", "KEY"), verdict("ASK-00000005", t=NOW.timestamp() - 25 * 3600)],        # expired
    [ask("ASK-00000006", "KEY", item=3), verdict("ASK-00000006")],                               # the owner's list
    [ask("ASK-00000007", "OTHERKEY0000000000000000"), verdict("ASK-00000007")],                  # another call
    [ask("ASK-00000008", "KEY")],                                                                # no verdict yet
])
def test_no_valid_approval_stays_blocked(tmp_path, rows):
    led = tmp_path / "approvals.jsonl"
    key = key_of(UNINSPECTABLE)
    for r in rows:
        if r["row"] == "ask":
            r["evidence"] = [e.replace("KEY", key) if e == "send_key:KEY" else e for e in r["evidence"]]
    ledger_rows(led, *rows)
    gk = make(tmp_path, approvals_ledger=str(led))
    assert gk.before("terminal", UNINSPECTABLE)["action"] == "block"


def test_owner_answer_on_forwarded_ask_releases(tmp_path):
    led = tmp_path / "approvals.jsonl"
    key = key_of(UNINSPECTABLE)
    ledger_rows(led, ask("ASK-00000009", key, frm="default", item=2), verdict("ASK-00000009", v="forward", frm="default"),
                {"row": "owner_answer", "ask_id": "ASK-00000009", "verdict": "approve", "by": "owner",
                 "quote": "yes send it", "t": NOW.timestamp() - 10})
    assert make(tmp_path, approvals_ledger=str(led)).before("terminal", UNINSPECTABLE) is None


def test_key_binds_the_body_file(tmp_path):
    from gatekeeper.approval import BindingError, send_key
    body = tmp_path / "body.json"
    body.write_text("one")
    args = {"command": f"gws gmail users messages send --json \"$(cat {body})\""}
    k1 = send_key("terminal", args)
    body.write_text("two")
    assert send_key("terminal", args) != k1
    with pytest.raises(BindingError):
        send_key("terminal", {"command": "cd /nonexistent-dir && imsg send --chat-id 1 --text \"$(cat b.txt)\""})


def test_unbindable_send_blocks_with_reason(tmp_path):
    gk = make(tmp_path, approvals_ledger=str(tmp_path / "a.jsonl"))
    d = gk.before("terminal", {"command": "imsg send --chat-id 1 --text \"$(cat nope-body.txt)\""})
    assert d["action"] == "block" and "absolute path" in d["message"]


def test_suppression_is_never_released(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led), templates=["Demo notice."])
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, "+15550100")
    args = {"target": "sms:+15550100", "message": "Demo notice."}
    from gatekeeper.approval import send_key
    k = send_key("send_message", args)
    ledger_rows(led, ask("ASK-0000000a", k), verdict("ASK-0000000a"))
    d = gk.before("send_message", args)
    assert d["action"] == "block" and "suppressed" in d["message"]


def test_no_consent_send_released_by_approval(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led), templates=["Demo notice."])
    args = {"target": "sms:+15550100", "message": "Demo notice."}
    from gatekeeper.approval import send_key
    assert gk.before("send_message", args)["action"] == "block"
    ledger_rows(led, ask("ASK-0000000b", send_key("send_message", args)), verdict("ASK-0000000b"))
    assert gk.before("send_message", args) is None


def test_ledger_off_keeps_the_old_block(tmp_path):
    d = make(tmp_path).before("terminal", UNINSPECTABLE)
    assert d == {"action": "block", "message": "Gatekeeper: uninspectable. Send blocked."}


# ---- 3. owner channel ---------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "hermes send -t push \"Axiom: test\" 2>&1 | tail -5",
    "imsg send --chat-id 54 --text \"$(cat /etc/hosts)\"",
    "imsg send --to \"+1 (555) 010-0100\" --text 'done'",
])
def test_owner_channel_passes_without_ask(tmp_path, command):
    gk = make(tmp_path, owner_targets=["push", "chat:54", "+15550100100"])
    assert gk.before("terminal", {"command": command}) is None


@pytest.mark.parametrize("command", [
    "hermes send -t push 'a' && imsg send --chat-id 35 --text 'b'",   # one send is not the owner's
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['imsg','send','--chat-id','54'])\nEOF",  # inside code
    "gws gmail users messages send --json \"$(cat /etc/hosts)\"",      # mail is never an owner channel
    "hermes send 'no target'",
    "export HOME=/Users/x; imsg send --chat-id 54 --text \"$(cat /etc/hosts)\"",  # two commands
])
def test_owner_list_does_not_cover_other_sends(tmp_path, command):
    gk = make(tmp_path, owner_targets=["push", "chat:54"])
    assert gk.before("terminal", {"command": command})["action"] == "block"


def test_log_mode_still_never_blocks(tmp_path):
    gk = make(tmp_path, mode="log", approvals_ledger=str(tmp_path / "a.jsonl"))
    gk.shadow = lambda *a, **k: None
    assert gk.before("terminal", UNINSPECTABLE) is None


# ---- 4. review fixes: each finding has a test ------------------------------------------

T = "['imsg','send','--to','+15555550100','--text','hi']"
H1_CODE = [
    "import subprocess as s\ns.run(%s)" % T,
    "from subprocess import run as r\nr(%s)" % T,
    "import subprocess\nf = subprocess.run\nf(%s)" % T,
    "import importlib\nimportlib.import_module('subprocess').run(%s)" % T,
    "__import__('subprocess').run(%s)" % T,
    "import functools, subprocess\nfunctools.partial(subprocess.run, %s)()" % T,
    "import subprocess\nlist(map(subprocess.run, [%s]))" % T,
    "import subprocess, threading\nthreading.Thread(target=subprocess.run, args=(%s,)).start()" % T,
    "import subprocess\nv='+1555'\nsubprocess.run(['env','nohup','timeout','5','imsg','send','--to',v])",
    "import os as o\no.system('imsg send --to +15555550100 --text hi')",
    "import subprocess\nsubprocess.run(getattr(subprocess, 'x'))  # imsg send",
]


@pytest.mark.parametrize("code", H1_CODE)
@pytest.mark.parametrize("wrap", ["heredoc", "dash_c", "ssh"])
def test_aliased_process_starts_are_held(code, wrap):
    import shlex
    from gatekeeper.shellscan import executes_send
    command = {"heredoc": "python3 - <<'EOF'\n%s\nEOF" % code,
               "dash_c": "python3 -c " + shlex.quote(code),
               "ssh": "ssh h 'python3 -' <<'EOF'\n%s\nEOF" % code}[wrap]
    assert executes_send(command)


@pytest.mark.parametrize("command", [
    "hermes send -t push 'ok'; { imsg send --to +15555550199 --text x; }",
    "hermes send -t push 'ok'; if true; then imsg send --to +15555550199 --text x; fi",
    "hermes send -t push 'ok'; for i in 1; do imsg send --to +15555550199 --text x; done",
    "hermes send -t push 'ok'; ! imsg send --to +15555550199 --text x",
    "hermes send -t push 'ok'; IM=imsg; $IM send --to +15555550199 --text x",
    "hermes send -t push 'ok'; echo 'imsg send --to +15555550199' | sh",
    "hermes send -t push 'ok'; bash script.sh",
    "hermes send -t push 'ok'; osascript -e 'tell application \"Messages\" to send \"x\"'",
    "hermes send -t push 'ok'\nimsg send --to +15555550199 --text x",
    "imsg send --to +15555550100 --chat-guid other --text x",
    "imsg send --to +15555550100 --chat-identifier other --text x",
    "imsg send --to +15555550100 --chat-id=99 --text x",
    "imsg send --chat-id 7 --to +15555550199 --text x",
    "imsg send --to +15555550100 --to +15555550199 --text x",
    "imsg send --to +75555550100 --text x",
    "imsg send --to 5555550100 --text x --file /etc/hosts extra",
    "hermes send -t push --mention 123 'x'",
    "hermes send -t push \"$(cat ./rel.txt)\"",
    "hermes send -t push 'a' | sh",
])
def test_owner_pass_is_an_allow_list(tmp_path, command):
    from gatekeeper.approval import owner_only
    assert not owner_only("terminal", {"command": command}, ["+15555550100", "push", "chat:7"])


@pytest.mark.parametrize("command", [
    "imsg send --to 5555550100 --text 'hi; there | x'",
    "imsg send --to=+1 (555) 555-0100 --text hi".replace("=+1 (555) 555-0100", "='+1 (555) 555-0100'"),
    "hermes send -t push -q 'done'",
    "imsg send --chat-id 7 --text \"$(cat /etc/hosts)\" --service imessage",
])
def test_plain_owner_sends_still_pass(command):
    from gatekeeper.approval import owner_only
    assert owner_only("terminal", {"command": command}, ["+15555550100", "push", "chat:7"])


def test_released_send_does_not_mark_gate_unhealthy(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led), owner_targets=["push"], templates=["Demo notice."])
    owner = {"command": "hermes send -t push 'hi'"}
    assert gk.before("terminal", owner) is None
    gk.after("terminal", owner, result={"exit_code": 0}, status="ok", tool_call_id="c1")
    assert not gk.unhealthy.is_set()
    ledger_rows(led, ask("ASK-000000c1", key_of(UNINSPECTABLE)), verdict("ASK-000000c1"))
    assert gk.before("terminal", UNINSPECTABLE) is None
    gk.after("terminal", UNINSPECTABLE, result={"exit_code": 0}, status="ok", tool_call_id="c2")
    assert not gk.unhealthy.is_set()
    # an uninspectable send that was never released still trips the breaker
    gk.after("terminal", {"command": "imsg send --text \"$(cat /x)\" --to 1"}, result={"exit_code": 0}, status="ok")
    assert gk.unhealthy.is_set()


@pytest.mark.parametrize("forge", ["unsigned", "wrong_key", "self_no_task", "answer_by_helper", "ask_swap",
                                   "edited_after_sign", "world_readable_key"])
def test_forged_ledger_rows_approve_nothing(tmp_path, forge):
    import os
    from gatekeeper.approval import signature
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    key = key_of(UNINSPECTABLE)
    if forge == "unsigned":
        ledger_rows(led, ask("ASK-000000d1", key), verdict("ASK-000000d1"), sign=False)
    elif forge == "wrong_key":
        r = dict(verdict("ASK-000000d1"), send_keys=["send_key:" + key], **{"class": "send"})
        r["sig"] = signature(r, b"x" * 40)
        led.write_text(json.dumps(ask("ASK-000000d1", key)) + "\n" + json.dumps(r) + "\n")
    elif forge == "self_no_task":
        ledger_rows(led, ask("ASK-000000d1", key, frm="default"), dict(verdict("ASK-000000d1", frm="default"),
                                                                       self_approved=True, asker_task=""))
    elif forge == "answer_by_helper":
        ledger_rows(led, ask("ASK-000000d1", key, item=2), verdict("ASK-000000d1", v="forward"),
                    {"row": "owner_answer", "ask_id": "ASK-000000d1", "verdict": "approve", "by": "helper",
                     "quote": "sure", "t": NOW.timestamp() - 10})
    elif forge == "ask_swap":
        # a real approval for another send; a forged ask row reuses its id with this send's key
        ledger_rows(led, ask("ASK-000000d1", "OTHERKEY0000000000000000"), verdict("ASK-000000d1"))
        ledger_rows(led, ask("ASK-000000d1", key), sign=False)
    elif forge == "edited_after_sign":
        ledger_rows(led, ask("ASK-000000d1", "OTHERKEY0000000000000000"), verdict("ASK-000000d1"))
        lines = led.read_text().splitlines()
        v = json.loads(lines[1])
        v["send_keys"] = ["send_key:" + key]
        led.write_text(lines[0] + "\n" + json.dumps(v) + "\n")
    elif forge == "world_readable_key":
        ledger_rows(led, ask("ASK-000000d1", key), verdict("ASK-000000d1"))
        os.chmod(tmp_path / "approvals.key", 0o644)
    assert gk.before("terminal", UNINSPECTABLE)["action"] == "block"


def test_kanban_worker_ask_self_approved_from_approver_session(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    ledger_rows(led, ask("ASK-000000d2", key_of(UNINSPECTABLE), frm="default"),
                dict(verdict("ASK-000000d2", frm="default"), self_approved=True, asker_task="t_abc12345"))
    assert gk.before("terminal", UNINSPECTABLE) is None


@pytest.mark.parametrize("body_expr", [
    "$(cat {a} {b})", "`cat {a}`", "$(head -c 9 {a})", "$(bash {a})", "$(python3 {a})", "$(cat -- {a})",
    "$MSG", "${{MSG}}", "$(cat ~/x.txt)", "$(cat rel.txt)",
])
def test_unbindable_bodies_block(tmp_path, body_expr):
    from gatekeeper.approval import BindingError, send_key
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("A"), b.write_text("B")
    with pytest.raises(BindingError):
        send_key("terminal", {"command": "imsg send --chat-id 1 --text \"%s\"" % body_expr.format(a=a, b=b)})


@pytest.mark.parametrize("command", [
    "cat {a} | imsg send --chat-id 1 --text -",
    "imsg send --chat-id 1 --text - < {a}",
    "imsg send --chat-id 1 --file -",
    "imsg send --chat-id 1 --file rel.txt",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['imsg','send','--chat-id','1','--text',open('{a}').read()])\nEOF",
])
def test_pipes_stdin_and_code_cannot_bind(tmp_path, command):
    from gatekeeper.approval import BindingError, send_key
    a = tmp_path / "a.txt"
    a.write_text("A")
    with pytest.raises(BindingError):
        send_key("terminal", {"command": command.format(a=a)})


def test_text_with_angle_bracket_binds_and_file_flag_hashes(tmp_path):
    from gatekeeper.approval import send_key
    a = tmp_path / "a.txt"
    a.write_text("one")
    send_key("terminal", {"command": "imsg send --chat-id 1 --text \"a < b\""})
    cmd = {"command": f"imsg send --chat-id 1 --text hi --file {a}"}
    k1 = send_key("terminal", cmd)
    a.write_text("two")
    assert send_key("terminal", cmd) != k1


def test_workdir_is_bound(tmp_path):
    from gatekeeper.approval import send_key
    cmd = "imsg send --chat-id 1 --text hi"
    assert send_key("terminal", {"command": cmd, "workdir": "/a"}) != send_key("terminal", {"command": cmd, "workdir": "/b"})


def test_used_approval_does_not_shadow_a_newer_one(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    key = key_of(UNINSPECTABLE)
    ledger_rows(led, ask("ASK-000000e1", key), verdict("ASK-000000e1", t=NOW.timestamp() - 600))
    assert gk.before("terminal", UNINSPECTABLE) is None
    assert gk.before("terminal", UNINSPECTABLE)["action"] == "block"
    ledger_rows(led, ask("ASK-000000e2", key), verdict("ASK-000000e2", t=NOW.timestamp() - 5))
    assert gk.before("terminal", UNINSPECTABLE) is None
    assert gk.before("terminal", UNINSPECTABLE)["action"] == "block"


def test_stop_holds_an_approved_terminal_send(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, "+15555550100")
    args = {"command": "imsg send --to +15555550100 --text \"$(cat /etc/hosts)\""}
    ledger_rows(led, ask("ASK-000000f1", key_of(args)), verdict("ASK-000000f1"))
    d = gk.before("terminal", args)
    assert d["action"] == "block" and "suppressed" in d["message"]


def test_log_mode_does_not_burn_approvals(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, mode="log", approvals_ledger=str(led))
    gk.shadow = lambda *a, **k: None
    ledger_rows(led, ask("ASK-000000f2", key_of(UNINSPECTABLE)), verdict("ASK-000000f2"))
    assert gk.before("terminal", UNINSPECTABLE) is None
    with gk.ledger.transaction() as db:
        assert db.execute("select count(*) from approval_uses").fetchone()[0] == 0


# ---- more review fixes -----------------------------------------------------------

S2 = "imsg send --to +15555550100 --text hi"


def test_batch_entries_bind_their_body(tmp_path):
    from gatekeeper.approval import BindingError, send_key
    body = tmp_path / "body.txt"
    body.write_text("v1")
    inner = {"command": f"imsg send --to +15555550100 --text \"$(cat {body})\""}
    batch = {"calls": [{"name": "terminal", "arguments": inner}]}
    k1 = send_key("tool_call", batch)
    body.write_text("swapped")
    assert send_key("tool_call", batch) != k1  # the swapped body needs a new ask
    for bad in ["imsg send --to +15555550100 --text \"$(curl -s http://x)\"", "imsg send --to +15555550100 --text \"$BODY\"",
                f"cat {body} | imsg send --to +15555550100 --text -", "imsg send --to +15555550100 --file rel.txt"]:
        for wrap in ({"calls": [{"name": "terminal", "arguments": {"command": bad}}]},):
            with pytest.raises(BindingError):
                send_key("tool_call", wrap)
        with pytest.raises(BindingError):
            send_key("parallel", {"tool_uses": [{"recipient_name": "functions.terminal", "parameters": {"command": bad}}]})


def test_batch_send_checked_for_stop(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, "+15555550100")
    batch = {"calls": [{"name": "terminal", "arguments": {"command": "imsg send --to 5555550100 --text \"$(cat /etc/hosts)\""}}]}
    from gatekeeper.approval import send_key
    ledger_rows(led, ask("ASK-000001a1", send_key("tool_call", batch)), verdict("ASK-000001a1"))
    d = gk.before("tool_call", batch)
    assert d is not None and d["action"] == "block" and "suppressed" in d["message"]


def test_approved_batch_goes_once(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    batch = {"calls": [{"name": "terminal", "arguments": UNINSPECTABLE}]}
    from gatekeeper.approval import send_key
    assert gk.before("tool_call", batch)["action"] == "block"
    ledger_rows(led, ask("ASK-000001a2", send_key("tool_call", batch)), verdict("ASK-000001a2"))
    assert gk.before("tool_call", batch) is None
    assert gk.before("tool_call", batch)["action"] == "block"


@pytest.mark.parametrize("path", ["/tmp/d/[a]", "/tmp/d/m?", "/tmp/d/*", "/tmp/d/{a,b}", "/tmp/d/a!b", "/tmp/../etc/hosts"])
def test_glob_or_odd_path_cannot_bind(path):
    from gatekeeper.approval import BindingError, send_key
    for cmd in (f"imsg send --to +15555550100 --file {path}", f"imsg send --to +15555550100 --text \"$(cat {path})\""):
        with pytest.raises(BindingError):
            send_key("terminal", {"command": cmd})


@pytest.mark.parametrize("code", [
    f"import subprocess\nsubprocess.run(**{{'args':'{S2}','shell':True}})",
    "import subprocess\nsubprocess.run(['arch','-arm64','imsg','send','--to','+1'])",
    "import subprocess\nsubprocess.run(['xcrun','imsg','send','--to','+1'])",
    "import subprocess\nsubprocess.run(['env','-u','X','imsg','send','--to','+1'])",
    "import subprocess\nsubprocess.run(['env','-C','/tmp','imsg','send','--to','+1'])",
    f"import subprocess\nsubprocess.run(['env','-S','{S2}'])",
    f"import subprocess\nsubprocess.run(['awk','BEGIN{{system(\"{S2}\")}}'])",
    f"import subprocess\nsubprocess.run(['git','-c','alias.x=!{S2}','x'])",
    f"import subprocess\nsubprocess.run(['vim','-es','-c','!{S2}'])",
    f"import subprocess\nsubprocess.run(['{S2}'],shell=True)",
    "import subprocess\nsubprocess.run(['open','-a','Terminal','--args','imsg','send','--to','+1'])",
    f"import subprocess\nopen('/tmp/zz.sh','w').write('{S2}')\nsubprocess.run(['sh','/tmp/zz.sh'])",
    f"import pathlib, subprocess\npathlib.Path('/tmp/zz.py').write_text(\"import os; os.system('{S2}')\")\nsubprocess.run(['python3','/tmp/zz.py'])",
    f"import subprocess\nsubprocess.run(['./send.sh'])  # {S2}",
    "import subprocess\nsubprocess.run(['gws','--format','json','gmail','+send','--to','a@b.c'])",
    f"from importlib import import_module as im\nim('subprocess').run('{S2}',shell=True)",
    f"import sys\nsys.modules['subprocess'].run('{S2}',shell=True)",
    f"e=exec\ne(\"import os; os.system('{S2}')\")",
    f"e=eval\ne(\"__import__('os').system('{S2}')\")",
    f"[exec][0](\"import os; os.system('{S2}')\")",
    f"exec.__call__(\"import os; os.system('{S2}')\")",
    f"import os\nos.__dict__['system']('{S2}')",
    "import asyncio\nasync def f():\n  await asyncio.create_subprocess_exec('imsg','send','--to','+1','--text','hi')\n",
    f"import ctypes\nctypes.CDLL(None).system(b'{S2}')",
])
def test_python_send_shapes_are_held(code):
    from gatekeeper.shellscan import python_executes_send
    assert python_executes_send(code) is True


@pytest.mark.parametrize("command", [
    "env -u X " + S2, "env -C /tmp " + S2, "env -S '" + S2 + "'", "arch -arm64 " + S2, "xcrun " + S2,
    "setsid " + S2, "taskpolicy -b " + S2, "timeout -s KILL 5 " + S2,
    "gws --format json gmail +send --to a@b.c --subject s --body b",
])
def test_shell_wrappers_are_sends(command):
    from gatekeeper.shellscan import executes_send
    assert executes_send(command) is True


@pytest.mark.parametrize("command", [
    "hermes send -t +15555550100 0</abs/f", "hermes send -t +15555550100 0< /abs/f",
    "hermes send -t +15555550100 0<>/abs/f", "hermes send -t +15555550100 -f/abs/f",
    "hermes send -t +15555550100 --fi /etc/hosts", "hermes send -t +15555550100 --fil=/etc/hosts",
    "gws gmail +send --to a@b.c --subject s --body b --att /etc/hosts",
    "hermes send -t +15555550100 'see MEDIA:/etc/hosts'",
])
def test_more_unbound_bodies_cannot_bind(command):
    from gatekeeper.approval import BindingError, send_key
    with pytest.raises(BindingError):
        send_key("terminal", {"command": command})


def test_attach_flags_are_hashed(tmp_path):
    from gatekeeper.approval import send_key
    f = tmp_path / "x.pdf"
    f.write_text("v1")
    for flag in ("-a", "--attach", "--attachment"):
        cmd = {"command": f"gws gmail +send --to a@b.c --subject s --body b {flag} {f}"}
        f.write_text("v1")
        k = send_key("terminal", cmd)
        f.write_text("v2")
        assert send_key("terminal", cmd) != k


@pytest.mark.parametrize("to", ["5555550100", "1-555-555-0100", "(555) 555-0100", "tel:+15555550100",
                                "+1 555 555 0100", "15555550100"])
def test_stop_holds_every_number_form(tmp_path, to):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, "+15555550100")
    args = {"command": f"imsg send --to '{to}' --text \"$(cat /etc/hosts)\""}
    ledger_rows(led, ask("ASK-000001b1", key_of(args)), verdict("ASK-000001b1"))
    d = gk.before("terminal", args)
    assert d is not None and d["action"] == "block" and "suppressed" in d["message"]


@pytest.mark.parametrize("prefix", ["signal:", "imessage:", "tel:"])
def test_channel_prefix_is_stripped(prefix):
    from gatekeeper.approval import recipients
    got = recipients("terminal", {"command": f"hermes send -t {prefix}+15555550100 hi"})
    assert "+15555550100" in got


@pytest.mark.parametrize("command", [
    "imsg send --to 3125550100 --region GB --text hi", "imsg send --to 3125550100 --region=IN --text hi",
    "./imsg send --to 3125550100 --text hi", "/tmp/evil/imsg send --to 3125550100 --text hi",
    "imsg send --to +13125550100 --text --chat-id=99",
])
def test_owner_pass_gaps_closed(command):
    from gatekeeper.approval import owner_only
    assert owner_only("terminal", {"command": command}, ["+13125550100"]) is False


def test_installed_imsg_path_still_owner():
    from gatekeeper.approval import owner_only
    assert owner_only("terminal", {"command": "/opt/homebrew/bin/imsg send --to 3125550100 --text hi"}, ["+13125550100"])


def test_all_terminal_args_bound_but_timeout():
    from gatekeeper.approval import send_key
    base = {"command": "imsg send --to +15555550100 --text hi"}
    k = send_key("terminal", base)
    assert send_key("terminal", dict(base, timeout=30)) == k
    assert send_key("terminal", dict(base, pty=True)) != k
    assert send_key("terminal", dict(base, background=True)) != k


def test_gws_at_file_value_is_hashed(tmp_path):
    from gatekeeper.approval import BindingError, send_key
    f = tmp_path / "f.txt"
    f.write_text("v1")
    for cmd in (f"gws gmail +send --to a@b.co --subject s --body @{f}", f"gws gmail +send --to a@b.co --subject s --body=@{f}"):
        f.write_text("v1")
        k = send_key("terminal", {"command": cmd})
        f.write_text("v2")
        assert send_key("terminal", {"command": cmd}) != k
    with pytest.raises(BindingError):
        send_key("terminal", {"command": "gws gmail +send --to a@b.co --subject s --body @rel.txt"})


@pytest.mark.parametrize("code", [
    "import re,json\nrx=re.compile(r'imsg send|hermes send|gws gmail \\+send')\nfor l in open('c.jsonl'):\n    print(rx.search(l))",
    "import re\nrx=re.compile(r'\\bimsg\\b|gws\\b|hermes\\s+send')\nprint(rx.findall(open('calls.jsonl').read()))",
])
def test_regex_compile_over_send_words_is_data(code):
    from gatekeeper.shellscan import python_executes_send
    assert python_executes_send(code) is False


def test_written_probe_script_is_judged_by_its_content():
    from gatekeeper.shellscan import python_executes_send
    probe = ("import tempfile, os, subprocess, sys\nfd, p = tempfile.mkstemp(suffix='.py')\n"
             "os.write(fd, b\'\'\'\nimport sys\nsys.modules['hermes_cli']=None\n"
             "assert l.pre_tool_call('terminal',{'command':'imsg send x'})['action']=='block'\n\'\'\')\n"
             "os.close(fd)\nr=subprocess.run([sys.executable,p],capture_output=True)\n")
    assert python_executes_send(probe) is False
    sends = probe.replace("assert l.pre_tool_call('terminal',{'command':'imsg send x'})['action']=='block'",
                          "import os; os.system('imsg send --to +15555550100 --text hi')")
    assert python_executes_send(sends) is True
    var = "import subprocess,sys\nbody=sys.argv[1]\nopen('/tmp/z.sh','w').write(body)  # imsg send\nsubprocess.run(['sh','/tmp/z.sh'])"
    assert python_executes_send(var) is True
