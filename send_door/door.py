"""The send door: the send login and the owner's yes live with another OS user than the agent.

Gatekeeper reads what an agent is about to run. Text can always be hidden one level deeper, so a gate
that reads text can be fooled. The door takes away what a hidden send needs. The send program's login,
the STOP list, the waiting asks, the signing key and the receipts belong to the door's user. The
agent's user gets one socket and three requests:

  {"send": {"channel": "sms", "to": "+15555550100", "text": "exact words"}}
  {"status": "<id>"}
  {"stop": "+15555550100"}                        add only; nothing on the socket can take a STOP off

A send goes out only when the owner said yes to that exact text for that exact person, the person is
not on the STOP list and it is not quiet hours there. Then it goes once. The yes is used up before the
send program starts, so a crash can lose a message but never repeat one.

The owner answers as the door's user, never through the agent:

  sudo -u door python3 -I /opt/send_door.py answer /var/lib/send-door/door.json yes K7Q2XM9D

or from a phone: ``replies`` is the owner's own command that prints new "send yes CODE" lines from a
channel only the door can read (its own bot, not the agent's chat). The agent is told "waiting", never
the code.

  {"socket": "/run/send-door/door.sock", "state_dir": "/var/lib/send-door",
   "senders": {"sms": ["/usr/local/bin/send-sms"]},   gets {"to": ..., "text": ...} on stdin
   "notify": ["/usr/local/bin/tell-owner"],           the question on stdin
   "replies": ["/usr/local/bin/owner-replies"],       optional
   "stop_list": "/srv/stop-list.jsonl",               optional, shared with Gatekeeper; the door only reads it
   "timezone": "America/Chicago", "start": "08:00", "end": "21:00"}

Start it from a small root-owned launcher with ``python3 -I`` (see tests/two_users/linux.sh). What
holds is the operating system: a separate user, a login the agent's user can't read, and no way for
the agent's user to become root or that user. Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import unicodedata
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from gatekeeper import consent, quiet_hours, stoplist, suppression
from gatekeeper.approval import handle_forms, recipient_forms
from gatekeeper.storage import Ledger, canonical_recipient, is_address, service_address

MAX_LINE = 32 * 1024
MAX_TEXT = 4000        # the owner reads all of it before saying yes
MAX_WAITING = 20
ASK_S = 24 * 3600      # an unanswered ask, or an unused yes, runs out after a day
TALK_S = 5.0           # one caller gets this long to send its whole request, and again to take the reply
SEND_S = 60.0
CODE = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
ANSWER = re.compile(r"\s*send\s+(yes|no)\s+([0-9A-Za-z]{8})\s*", re.I)
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS asks (id TEXT PRIMARY KEY, digest TEXT NOT NULL, channel TEXT NOT NULL, recipient TEXT NOT NULL, "
    "text TEXT NOT NULL, code TEXT NOT NULL, at REAL NOT NULL, state TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS approvals (ask_id TEXT PRIMARY KEY, digest TEXT NOT NULL, at REAL NOT NULL, used REAL, sig TEXT NOT NULL)",
)


class Refused(ValueError):
    """The request is not one the door takes. The text is fixed and safe to show the agent."""


def digest(channel: str, to: str, text: str) -> str:
    return hashlib.sha256(json.dumps([channel, to, text], ensure_ascii=True).encode()).hexdigest()


def run(argv: Any, text: str = "", timeout: float = 15.0) -> str:
    """One of the owner's own commands, from the config: a fixed list, no shell, a bare environment."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv) or not argv[0].startswith("/"):
        raise OSError("a command must be a list that starts with an absolute path")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": pwd.getpwuid(os.geteuid()).pw_dir}
    done = subprocess.run(argv, input=text.encode(), capture_output=True, timeout=timeout, check=False, env=env, cwd="/")
    if done.returncode:
        raise OSError("a command of the door failed")
    return done.stdout[:1 << 20].decode("utf-8", "replace")


def plain(text: Any, limit: int, what: str) -> str:
    """Text the owner can judge by reading it: no control, direction or invisible characters."""
    if not isinstance(text, str) or not text.strip() or len(text) > limit:
        raise Refused(f"{what} must be 1 to {limit} characters")
    for c in text:
        kind = unicodedata.category(c)
        if (kind in {"Cc", "Cs", "Co", "Cn"} and c not in "\n\t") or (kind == "Cf" and c not in "\u200d") or kind in {"Zl", "Zp"}:
            raise Refused(f"{what} has a character the owner could not see")
    return text


class Door:
    def __init__(self, config: dict, *, clock: Callable[[], float] = time.time):
        self.config, self.clock = config, clock
        self.dir = Path(config["state_dir"])
        info = os.lstat(self.dir)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SystemExit(f"send door: {self.dir} must belong to the door's user, mode 0700")
        self.senders = {consent.channel_id(k): v for k, v in config.get("senders", {}).items()}
        quiet_hours.window(config.get("start", "08:00"), config.get("end", "21:00"))
        self.key = self._key()
        self.ledger = Ledger(self._connect)
        with self.ledger.transaction() as db:
            for statement in _SCHEMA:
                db.execute(statement)

    # ---- the door's own files --------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.dir / "door.db", timeout=10)

    def _key(self) -> bytes:
        path = self.dir / "sign.key"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w") as handle:
                handle.write(secrets.token_hex(32))
        key = path.read_bytes().strip()
        if len(key) < 32:
            raise SystemExit("send door: sign.key is too short")
        return key

    def _sign(self, *parts: Any) -> str:
        return hmac.new(self.key, json.dumps(parts, ensure_ascii=True).encode(), hashlib.sha256).hexdigest()

    def receipt(self, event: str, ask: str, body: str, reason: str) -> None:
        """One signed line, chained to the one before, on disk before anything happens."""
        path = self.dir / "receipts.jsonl"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+b") as handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - 4096))
            lines = handle.read().splitlines()
            before = json.loads(lines[-1])["sig"] if lines else ""
            row = {"at": round(self.clock(), 3), "event": event, "id": ask, "digest": body, "reason": reason, "before": before}
            row["sig"] = self._sign(row)
            handle.write(json.dumps(row, separators=(",", ":")).encode() + b"\n")
            handle.flush()
            os.fsync(handle.fileno())

    def check_receipts(self) -> int:
        """How many receipts there are; raises when one was changed, removed from the middle or added."""
        path, before, count = self.dir / "receipts.jsonl", "", 0
        for line in path.read_text().splitlines() if path.exists() else ():
            row = json.loads(line)
            sig = row.pop("sig")
            if row["before"] != before or not hmac.compare_digest(sig, self._sign(row)):
                raise ValueError(f"receipt {count + 1} does not verify")
            before, count = sig, count + 1
        return count

    # ---- the agent's side ------------------------------------------------------------------

    def _person(self, db: sqlite3.Connection, to: str) -> list:
        """Every written form a STOP may be kept under. A handle must be linked to a person first."""
        if service_address(to):
            raise Refused("that is a chat service's own address; name the person by number or email")
        if is_address(to):
            return recipient_forms(to)
        forms = handle_forms(to)
        if not any(suppression.matched(db, f) for f in forms):
            raise Refused("the door can't tell whose handle that is; the owner links it first")
        return forms

    def _stopped(self, db: sqlite3.Connection, forms: list) -> bool:
        if suppression.check_person(db, forms):
            return True
        shared = self.config.get("stop_list")  # read only here: a list the agent's side keeps can only add a STOP
        if not shared:
            return False
        try:
            return stoplist.stopped(shared, stoplist.ids(forms))
        except stoplist.Unreadable:
            raise Refused("the shared STOP list can't be read") from None

    def _quiet(self, db: sqlite3.Connection, channel: str, to: str) -> bool:
        contact = consent.contact(db, to, channel)
        contact.setdefault("timezone", "")
        contact["timezone"] = contact["timezone"] or self.config.get("timezone", "")
        found = quiet_hours.check(contact, datetime.fromtimestamp(self.clock(), timezone.utc),
                                  self.config.get("start", "08:00"), self.config.get("end", "21:00"))
        if found and found[1] == "unknown_timezone":
            raise Refused("no timezone is set for that person")
        return bool(found)

    def _approval(self, db: sqlite3.Connection, body: str) -> Optional[str]:
        for row in db.execute("SELECT * FROM approvals WHERE digest=? AND used IS NULL ORDER BY at", (body,)).fetchall():
            if hmac.compare_digest(row["sig"], self._sign("yes", row["ask_id"], body, row["at"])) and \
                    0 <= self.clock() - row["at"] <= ASK_S:
                return row["ask_id"]
        return None

    def send(self, ask: Any) -> dict:
        if not isinstance(ask, dict) or set(ask) != {"channel", "to", "text"}:
            raise Refused("a send has exactly channel, to and text")
        channel = ask["channel"] if isinstance(ask["channel"], str) else ""
        if channel not in self.senders:
            raise Refused("no such channel")
        to, text = canonical_recipient(plain(ask["to"], 256, "to")), plain(ask["text"], MAX_TEXT, "text")
        if to.startswith("-"):
            raise Refused("to can't start with a dash")
        body = digest(channel, to, text)
        with self.ledger.transaction() as db:
            if self._stopped(db, self._person(db, to)):
                self.receipt("refused", body[:16], body, "stop")
                return {"status": "refused", "reason": "that person said STOP"}
            approved = self._approval(db, body)
            if approved is None:
                return self._wait(db, channel, to, text, body)
            if self._quiet(db, channel, to):
                return {"status": "waiting", "id": approved, "reason": "approved; it is quiet hours there, ask again later"}
            # The yes is spent, and that is on disk, before the send program starts.
            db.execute("UPDATE approvals SET used=? WHERE ask_id=?", (self.clock(), approved))
            db.execute("UPDATE asks SET state='attempted', text='' WHERE id=?", (approved,))
            self.receipt("attempt", approved, body, "the owner's yes")
        try:
            run(self.senders[channel], json.dumps({"to": to, "text": text}), SEND_S)
        except (OSError, subprocess.SubprocessError):
            self._finish(approved, body, "uncertain")
            return {"status": "uncertain", "id": approved, "reason": "the send program failed; not tried again without a new yes"}
        self._finish(approved, body, "sent")
        return {"status": "sent", "id": approved}

    def _finish(self, ask: str, body: str, state: str) -> None:
        self.receipt(state, ask, body, "")
        with self.ledger.transaction() as db:
            db.execute("UPDATE asks SET state=? WHERE id=?", (state, ask))

    def _wait(self, db: sqlite3.Connection, channel: str, to: str, text: str, body: str) -> dict:
        now = self.clock()
        db.execute("UPDATE asks SET state='expired', text='' WHERE state='waiting' AND at<?", (now - ASK_S,))
        old = db.execute("SELECT id FROM asks WHERE digest=? AND state='waiting'", (body,)).fetchone()
        if old:
            return {"status": "waiting", "id": old["id"], "reason": "the owner has not answered yet"}
        if db.execute("SELECT count(*) FROM asks WHERE state='waiting'").fetchone()[0] >= MAX_WAITING:
            raise Refused("too many asks are waiting for the owner")
        ask, code = secrets.token_hex(8), "".join(secrets.choice(CODE) for _ in range(8))
        shown = "\n".join("| " + line for line in text.split("\n"))
        run(self.config.get("notify"), f"Your agent asks to send this.\nChannel: {channel}\nTo: {to}\nText, every line after the bar:\n{shown}\n\n"
            f"Answer at the door only, never in your agent's chat:\nsend yes {code}\nsend no {code}\n", 10.0)
        db.execute("INSERT INTO asks VALUES (?,?,?,?,?,?,?,'waiting')", (ask, body, channel, to, text, code, now))
        return {"status": "waiting", "id": ask, "reason": "the owner was asked"}

    def status(self, ask: Any) -> dict:
        with self.ledger.transaction() as db:
            row = db.execute("SELECT state FROM asks WHERE id=?", (str(ask),)).fetchone()
        return {"status": row["state"] if row else "unknown"}

    def stop(self, who: Any) -> dict:
        to = canonical_recipient(plain(who, 256, "stop"))
        with self.ledger.transaction() as db:
            for form in recipient_forms(to) if is_address(to) else handle_forms(to):
                self.ledger.optout(db, form)
        return {"status": "stopped"}

    # ---- the owner's side ------------------------------------------------------------------

    def answer(self, code: str, yes: bool) -> str:
        with self.ledger.transaction() as db:
            row = next((r for r in db.execute("SELECT * FROM asks WHERE state='waiting'").fetchall()
                        if hmac.compare_digest(r["code"].encode(), str(code).upper().encode())), None)
            now = self.clock()
            if row is None or now - row["at"] > ASK_S:
                return "No waiting ask has that code."
            if yes:
                db.execute("INSERT INTO approvals VALUES (?,?,?,NULL,?)",
                           (row["id"], row["digest"], now, self._sign("yes", row["id"], row["digest"], now)))
            db.execute("UPDATE asks SET state=?, code='' WHERE id=?", ("approved" if yes else "refused", row["id"]))
            self.receipt("yes" if yes else "no", row["id"], row["digest"], "owner")
        return f"{'Approved' if yes else 'Refused'}: {row['id']}. " + ("It goes once, when the agent asks again." if yes else "")

    def take_replies(self) -> None:
        if not self.config.get("replies"):
            return
        try:
            lines = run(self.config["replies"], timeout=10.0).splitlines()
        except (OSError, subprocess.SubprocessError):
            return  # no answers yet; every ask stays waiting
        for line in lines[:100]:
            m = ANSWER.fullmatch(line[:200])
            if m:
                self.answer(m.group(2), m.group(1).lower() == "yes")

    def owner(self, verb: str, args: list) -> str:
        with self.ledger.transaction() as db:
            if verb == "link" and len(args) == 2 and (args[1] == "nobody" or is_address(args[1])):
                suppression.link(db, handle_forms(args[0]), [] if args[1] == "nobody" else recipient_forms(args[1]))
                return "Linked."
            if verb == "zone" and len(args) == 3:
                consent.record(db, canonical_recipient(args[0]), args[1], "owner", datetime.now(timezone.utc).date().isoformat(), args[2])
                return "Timezone kept for that person on that channel."
            if verb == "waiting" and not args:
                rows = db.execute("SELECT * FROM asks WHERE state='waiting' ORDER BY at").fetchall()
                return "\n\n".join(f"{r['code']}  {r['channel']} to {r['recipient']}\n{r['text']}" for r in rows) or "Nothing is waiting."
        raise SystemExit("usage: link <handle> <number, email or nobody> | zone <who> <channel> <timezone> | waiting")

    # ---- the socket ------------------------------------------------------------------------

    def handle(self, line: bytes) -> dict:
        try:
            ask = json.loads(line)
            if not isinstance(ask, dict) or len(ask) != 1:
                raise Refused("one request at a time: send, status or stop")
            (verb, value), = ask.items()
            if verb not in {"send", "status", "stop"}:
                raise Refused("the door takes send, status and stop")
            self.take_replies()
            return getattr(self, verb)(value)
        except Refused as exc:
            return {"status": "refused", "reason": str(exc)}
        except Exception as exc:  # anything unexpected refuses, and says only what kind it was
            return {"status": "refused", "reason": f"the door could not do that ({type(exc).__name__})"}

    def _claim_socket(self) -> None:
        path = Path(self.config["socket"])
        folder = os.lstat(path.parent)
        if not stat.S_ISDIR(folder.st_mode) or folder.st_uid not in (0, os.geteuid()) or folder.st_mode & 0o022:
            raise SystemExit(f"send door: {path.parent} must belong to root or the door's user, and nobody else may write to it")
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)
        except FileNotFoundError:
            pass

    def serve(self, ready: Callable[[], None] = lambda: None) -> None:
        self._claim_socket()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            old = os.umask(0o117)  # owner and group only: the agent's user is in the socket's group
            try:
                server.bind(self.config["socket"])
            finally:
                os.umask(old)
            server.listen(8)
            ready()
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        reply = self.handle(_line(conn))
                        conn.settimeout(TALK_S)
                        conn.sendall(json.dumps(reply).encode() + b"\n")
                    except OSError:
                        continue


def _line(conn: socket.socket) -> bytes:
    """One line within TALK_S in all, however slowly it is sent."""
    stop, line = time.monotonic() + TALK_S, b""
    while b"\n" not in line:
        left = stop - time.monotonic()
        if left <= 0 or len(line) > MAX_LINE:
            raise OSError("no complete request")
        conn.settimeout(left)
        part = conn.recv(4096)
        if not part:
            raise OSError("closed")
        line += part
    return line.split(b"\n", 1)[0]


def ask_door(path: str, request: dict, timeout: float = 120.0) -> dict:
    """The agent's side."""
    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        conn.sendall(json.dumps(request).encode() + b"\n")
        with conn.makefile("rb") as reply:
            return json.loads(reply.readline())


USAGE = """agent:  ask <socket> <channel> <to>  (the text on stdin) | status <socket> <id> | stop <socket> <who>
owner:  serve <door.json> | answer <door.json> yes|no <code> | waiting|link|zone|receipts <door.json> ..."""


def main(argv: list) -> int:
    if len(argv) == 4 and argv[0] == "ask":
        print(json.dumps(ask_door(argv[1], {"send": {"channel": argv[2], "to": argv[3], "text": sys.stdin.read()}})))
        return 0
    if len(argv) == 3 and argv[0] in {"status", "stop"}:
        print(json.dumps(ask_door(argv[1], {argv[0]: argv[2]})))
        return 0
    if len(argv) < 2 or argv[0] not in {"serve", "answer", "waiting", "link", "zone", "receipts"}:
        print(USAGE, file=sys.stderr)
        return 2
    if not sys.flags.isolated:
        print("send door: start me with python3 -I, or code in the current folder could run as the door", file=sys.stderr)
        return 2
    os.umask(0o077)
    door = Door(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    if argv[0] == "serve":
        door.serve()
    elif argv[0] == "answer" and len(argv) == 4 and argv[2] in {"yes", "no"}:
        print(door.answer(argv[3], argv[2] == "yes"))
    elif argv[0] == "receipts":
        print(f"{door.check_receipts()} receipts, all signed and in order")
    else:
        print(door.owner(argv[0], argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
