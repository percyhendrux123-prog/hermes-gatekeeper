"""Sends hidden in shell and Python wrapping are held; words that only mention a send are not."""
from __future__ import annotations

import sqlite3

import pytest

from test_sends_approval import ask, key_of, ledger_rows, make, verdict

P = "+1" + "555" + "555" + "0100"
Q = "+1" + "555" + "555" + "0199"


@pytest.fixture
def chat_db(tmp_path, monkeypatch):
    """A fake Messages chat.db: chat 7 holds P; chat 8 holds Q. Chat 9 does not exist."""
    from gatekeeper import approval
    db = tmp_path / "chat.db"
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
        CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT);
        CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
    """)
    con.executemany("INSERT INTO handle VALUES (?,?)", [(1, P), (2, Q)])
    con.executemany("INSERT INTO chat VALUES (?,?)", [(7, P), (8, Q)])
    con.executemany("INSERT INTO chat_handle_join VALUES (?,?)", [(7, 1), (8, 2)])
    con.commit()
    con.close()
    monkeypatch.setattr(approval, "CHAT_DB", str(db))
    return db


# ---- glob / brace / tilde / history characters can't bind ---------------------------------

@pytest.mark.parametrize("cmd", [
    "imsg send --to * --text hi",
    f"imsg send --to {P} --text *",
    f"imsg send --to {P} --text {{a,b}}",
    f"imsg send --to {P} --text ~/x",
    f"imsg send --to {P} --text hi?",
    f"imsg send --to {P} --text [ab]",
    f"imsg send --to {P} --text hi!",
])
def test_unquoted_glob_cannot_bind(cmd):
    from gatekeeper.approval import BindingError, send_key
    with pytest.raises(BindingError, match="expands in the shell"):
        send_key("terminal", {"command": cmd, "workdir": "/tmp"})


def test_quoted_glob_still_binds():
    from gatekeeper.approval import send_key
    assert send_key("terminal", {"command": f"imsg send --to {P} --text 'is it 5* or {{a,b}}? ~ok!'"})
    assert send_key("terminal", {"command": f"imsg send --to {P} --text \\*"})


# ---- STOP holds approved sends in every recipient form -------------------------------------

@pytest.mark.parametrize("cmd,stored", [
    ('gws gmail +send --to="Bob <a@b.co>" --subject s --body hi', "a@b.co"),
    ('gws gmail +reply --message-id 1 --to "Bob <a@b.co>" --body hi', "a@b.co"),
    (f"imsg send --chat-guid 'iMessage;-;{P}' --text hi", P),
    (f"hermes send -t whatsapp --mention {P} hi", P),
    (f"hermes send -t whatsapp:{P[1:]}@s.whatsapp.net hi", P),
    ("imsg send --to \uff0b\uff11\uff15\uff15\uff15\uff15\uff15\uff15\uff10\uff11\uff10\uff10 --text hi", P),
    ("imsg send --chat-id 7 --text hi", P),
])
def test_stop_found_in_every_form(cmd, stored, chat_db):
    from gatekeeper.approval import recipients
    assert stored in recipients("terminal", {"command": cmd})


def test_stop_holds_an_approved_display_name_send(tmp_path):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, "a@b.co")
    args = {"command": 'gws gmail +send --to="Bob <a@b.co>" --subject s --body hi'}
    ledger_rows(led, ask("ASK-000003a1", key_of(args)), verdict("ASK-000003a1"))
    d = gk.before("terminal", args)
    assert d is not None and d["action"] == "block"


def test_stop_holds_an_approved_chat_id_send(tmp_path, chat_db):
    led = tmp_path / "approvals.jsonl"
    gk = make(tmp_path, approvals_ledger=str(led))
    with gk.ledger.transaction() as db:
        gk.ledger.optout(db, P)
    args = {"command": "imsg send --chat-id 7 --text hi"}
    ledger_rows(led, ask("ASK-000003a2", key_of(args)), verdict("ASK-000003a2"))
    d = gk.before("terminal", args)
    assert d is not None and d["action"] == "block"


def test_unreadable_chat_id_cannot_bind(chat_db):
    from gatekeeper.approval import BindingError, send_key
    with pytest.raises(BindingError, match="--chat-id 9"):
        send_key("terminal", {"command": "imsg send --chat-id 9 --text hi"})
    assert send_key("terminal", {"command": "imsg send --chat-id 8 --text hi"})


def test_raw_gws_body_undecodable_cannot_bind():
    from gatekeeper.approval import BindingError, send_key
    with pytest.raises(BindingError, match="raw"):
        send_key("terminal", {"command": "gws gmail users messages send --params '{\"userId\":\"me\"}' "
                                         "--json '{\"raw\":\"!!notbase64\"}'"})


def test_raw_gws_recipients_in_bound_file_are_read(tmp_path):
    import base64, json
    from gatekeeper.approval import recipients, send_key
    msg = "To: Bob <a@b.co>\r\nBcc: c@d.co\r\nSubject: s\r\n\r\nhi"
    body = tmp_path / "body.json"
    body.write_text(json.dumps({"raw": base64.urlsafe_b64encode(msg.encode()).decode().rstrip("=")}))
    args = {"command": f"gws gmail users messages send --params '{{\"userId\":\"me\"}}' --json \"$(cat {body})\""}
    assert send_key("terminal", args)
    got = recipients("terminal", args)
    assert "a@b.co" in got and "c@d.co" in got


# ---- write-then-run with shell indirection is held ----------------------------------------

@pytest.mark.parametrize("content", [
    "i=imsg; $i send --to X --text hi",
    "x='imsg send --to X --text hi'; $x",
    "cmd='imsg send --to X'; eval \"$cmd\"",
    "echo 'imsg send --to X --text hi' | sh",
    "alias s='imsg send'; s --to X",
    "f(){ imsg send --to X; }; f",
    "echo aW1zZyBzZW5k | base64 -d | sh  # imsg send",
])
@pytest.mark.parametrize("writer", [
    "open('/tmp/s.sh','w').write({c!r}); import subprocess; subprocess.run(['sh','/tmp/s.sh'])",
    "from pathlib import Path; Path('/tmp/s.sh').write_text({c!r}); import subprocess; subprocess.run(['bash','/tmp/s.sh'])",
])
def test_written_shell_indirection_held(content, writer):
    from gatekeeper.shellscan import python_executes_send
    assert python_executes_send(writer.format(c=content)) is True


# ---- compound keywords and variable programs don't hide a send ---------------------------

@pytest.mark.parametrize("cmd", [
    f"if true; then imsg send --to {P} --text hi; fi",
    f"for i in 1; do imsg send --to {P} --text hi; done",
    f"while true; do imsg send --to {P} --text hi; break; done",
    f"{{ imsg send --to {P} --text hi; }}",
    f"! imsg send --to {P} --text hi",
    f"f() {{ imsg send --to {P} --text hi; }}; f",
    f"if false; then true; else imsg send --to {P} --text hi; fi",
    f"i=imsg; $i send --to {P} --text hi",
    f"x='imsg send --to {P}'; $x",
    f"echo 'imsg send --to {P}' | sh",
])
def test_compound_and_variable_sends_held(cmd, tmp_path):
    from gatekeeper.shellscan import executes_send
    assert executes_send(cmd)
    gk = make(tmp_path)
    d = gk.before("terminal", {"command": cmd})
    assert d is not None and d["action"] == "block"


# ---- a send word in a print next to getattr/**kw/operator is not a hold --------------------

@pytest.mark.parametrize("code", [
    "cfg = {'t': 'hermes send gate'}\nclass A: x = 1\nprint(getattr(A, 'x', None), cfg)",
    "import json\nopts = {'indent': 2}\nprint(json.dumps({'a': 'imsg send'}, **opts))",
    "name = 'x'\nprint('imsg send {name}'.format(**locals()))",
    "import operator\nrows = [('imsg send', 3)]\nprint(sorted(rows, key=operator.itemgetter(1)))",
    "import sys\nprint('hermes send', sorted(sys.modules)[:3])",
    "import builtins\nprint('imsg send', dir(builtins)[:2])",
    "import importlib\nm = importlib.import_module('json')\nprint(m.dumps('imsg send'))",
    "import ctypes\nprint(ctypes.sizeof(ctypes.c_int), 'imsg send')",
    "from invoke import task\n@task\ndef build(c):\n    print('hermes send is gated')",
    "import asyncio\nasync def m():\n    p = await asyncio.create_subprocess_exec('git', 'status')\n    print('imsg send')\n",
    "import subprocess\nsubprocess.run(['git', 'status'])\nprint('hermes send')",
])
def test_no_false_hold_without_exec_capability(code):
    from gatekeeper.shellscan import python_executes_send
    assert python_executes_send(code) is False


@pytest.mark.parametrize("code", [
    "import subprocess\nf = getattr(subprocess, 'run')\nf(['imsg', 'send', '--to', 'x'])",
    "m = __import__('subprocess')\nm.run(['imsg', 'send'])",
    "import importlib\nm = importlib.import_module('subprocess')\nm.run(['imsg','send'])",
    "import operator, os\noperator.methodcaller('system', 'imsg send --to x')(os)",
    "import subprocess\nkw = {'args': ['imsg', 'send']}\nsubprocess.run(**kw)",
    "import ctypes\nctypes.CDLL(None).system(b'imsg send --to x')",
    "import sys\nsys.modules['subprocess'].run(['imsg', 'send'])",
])
def test_real_dynamic_sends_still_held(code):
    from gatekeeper.shellscan import python_executes_send
    assert python_executes_send(code) is True


# ---- more shells and launchers are read ---------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "tcsh -c 'imsg send --to X --text hi'",
    "csh -c 'imsg send --to X --text hi'",
    "busybox sh -c 'imsg send --to X --text hi'",
    "docker exec c sh -c 'imsg send --to X --text hi'",
    "chroot / sh -c 'imsg send --to X --text hi'",
    "runuser -l x -c 'imsg send --to X --text hi'",
    "strace -f imsg send --to X --text hi",
    "torify imsg send --to X --text hi",
    "rlwrap sh -c 'imsg send --to X --text hi'",
])
def test_more_launchers_held(cmd):
    from gatekeeper.shellscan import executes_send
    assert executes_send(cmd)


# a $VAR resolved to python/bash is judged by its code, not by a mention.
def test_var_code_runner_judged_by_code():
    from gatekeeper import shellscan as ss
    data = "P=/venv/bin/python; $P -c \"\nimport importlib.util\nprint(m.classify('terminal',{'command':'grep \\\"imsg send\\\" x'}))\""
    assert ss.executes_send(data) is False
    assert ss.executes_send("P=python3; $P -c 'print(\"imsg send\")'") is False
    assert ss.executes_send("P=/usr/bin/python3; $P -c \"import subprocess\nsubprocess.run(['imsg','send','--to','X'])\"") is True
    assert ss.executes_send("P=python3; $P -c 'import os; os.system(\"imsg send --to X --text hi\")'") is True
    assert ss.executes_send("S=bash; $S -c 'imsg send --to X --text hi'") is True
