"""One STOP list for everything that sends: Gatekeeper in every profile, the send door, your own scripts.

Gatekeeper's own records belong to one profile, and a script that sends by itself reads none of them. This
is one file beside them: a line per written form of each person who said STOP, as a hash, with the time. It
only grows. A list that is set but can't be read stops the send.

  python3 -m gatekeeper.stoplist new   ~/.hermes/stop-list.jsonl
  python3 -m gatekeeper.stoplist add   ~/.hermes/stop-list.jsonl +15555550100
  python3 -m gatekeeper.stoplist check ~/.hermes/stop-list.jsonl +15555550100     (or: chat-id:72)

``check`` ends with 0 when none of them said STOP, 3 when somebody did, 2 when it can't tell. A sending
script goes on only at 0. It says ok for a whole number, an email, and a chat (``chat-id:``, ``chat-guid:``,
``chat-identifier:``) whose every member it can name. ``telegram:<digits>`` is STOP or can't tell: that person's STOP
may be under their number. Anything else is can't tell.

Run it from the plugin's folder, where the ``gatekeeper`` package is. ``export <list> <data.db> ...`` copies the STOPs a
profile already holds; Gatekeeper does the same by itself the next time that profile sends.
"""
from contextlib import closing
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time

from .approval import BindingError, chat_members, handle_forms, recipient_forms
from .storage import is_address, is_plain_email, is_plain_number, suppression_id

MAX_LIST = 32 * 1024 * 1024
LOCK_S = 5.0
_ID = re.compile(r"[0-9a-f]{64}")


class Unreadable(Exception):
    """The list can't be read or written, or the question can't be answered. Nothing may be sent."""


def _path(path):
    return os.path.expanduser(os.path.expandvars(str(path)))


def forms(who):
    return recipient_forms(who) if is_address(who) else handle_forms(who)


def ids(names):
    out = set()
    for name in names:
        try:
            out.add(suppression_id(name))
        except ValueError:
            continue  # one written form the list can't key; the person's other forms can
    return out


def new(path):
    os.close(os.open(_path(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))


def append(path, keys, source):
    line = json.dumps({"ids": sorted(keys), "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "source": source}) + "\n"
    try:
        fd = os.open(_path(path), os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW)
    except OSError as exc:
        raise Unreadable("the STOP list can't be written") from exc
    with os.fdopen(fd, "r+b") as handle:
        stop = time.monotonic() + LOCK_S
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > stop:
                    raise Unreadable("the STOP list is busy") from None
                time.sleep(0.05)
        try:
            handle.write(line.encode())
            handle.flush()
            os.fsync(handle.fileno())
        except OSError as exc:
            raise Unreadable("the STOP list can't be written") from exc


def add(path, who, source="owner"):
    keys = ids(forms(who))
    if not keys:
        raise Unreadable("that is not a number, email or handle")
    if not keys <= read(path):  # the same STOP a thousand times is one line
        append(path, keys, source)


def read(path):
    """Every id on the list. A damaged line may hide a STOP, so it raises."""
    found = set()
    try:
        fd = os.open(_path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_LIST:
                raise Unreadable("the STOP list is not a file the gate can read")
            for raw in handle:
                if not raw.strip():
                    continue
                keys = json.loads(raw)["ids"]
                if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and _ID.fullmatch(k) for k in keys):
                    raise ValueError("not a STOP")
                found.update(keys)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise Unreadable("the STOP list can't be read") from exc
    return found


def stopped(path, keys):
    """True when one of these ids is on the list."""
    return bool(set(keys) & read(path))


def person(who):
    """(written forms, may the answer be ok) for one person named in full; Unreadable for anything else."""
    if is_plain_number(who) or is_plain_email(who):
        return recipient_forms(who), True
    if re.fullmatch(r"telegram:[0-9]{1,20}", who):
        return handle_forms(who), False
    raise Unreadable("name one person by a whole number or an email, or a chat as chat-id:<number>")


def check(path, who):
    """True when this person, or anyone in this chat (``chat-id:72``, ``chat-guid:...``), said STOP."""
    kind, colon, value = who.partition(":")
    if colon and kind in {"chat-id", "chat-guid", "chat-identifier"}:
        try:
            people = [(recipient_forms(p), True) for p in chat_members(kind[5:], value)]
        except BindingError as exc:
            raise Unreadable("the gate can't name everybody in that chat") from exc
    else:
        people = [person(who)]
    keys = [ids(written) for written, _ in people]
    if not keys or not all(keys):
        raise Unreadable("that names nobody the list can be asked about")
    if stopped(path, set().union(*keys)):
        return True
    if not all(sure for _, sure in people):
        raise Unreadable("no STOP under that id, but there may be one under the person's number")
    return False


def held(database):
    """The STOP ids in one profile's own record (its data.db), read-only."""
    try:
        path = Path(_path(database)).resolve(strict=True)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            return {str(r[0]) for r in db.execute("SELECT recipient_id FROM suppressions")}
    except (OSError, sqlite3.Error) as exc:
        raise Unreadable("a profile's record can't be read") from exc


def share(path, keys, source):
    """Add the ids that are not on the list yet; return the whole list."""
    listed = read(path)
    missing = set(keys) - listed
    if missing:
        append(path, missing, source)
    return listed | missing


def main(argv):
    try:
        if len(argv) == 2 and argv[0] == "new":
            new(argv[1])
            print("Made an empty STOP list.")
            return 0
        if len(argv) == 3 and argv[0] == "add":
            person(argv[2])
            add(argv[1], argv[2])
            print("Added. Nothing that reads this list sends to them again.")
            return 0
        if len(argv) >= 3 and argv[0] == "export":
            keys = set().union(*[held(database) for database in argv[2:]])
            share(argv[1], keys, "export")
            print(f"{len(keys)} STOP ids from {len(argv) - 2} profile(s) are on the list.")
            return 0
        if len(argv) >= 3 and argv[0] == "check":
            if any([check(argv[1], who) for who in argv[2:]]):
                print("STOP")
                return 3
            print("ok")
            return 0
    except (Unreadable, OSError) as exc:
        print(f"can't tell: {exc}", file=sys.stderr)
        return 2
    print("usage: new <list> | add <list> <who> | check <list> <who or chat-id:N> ... | export <list> <data.db> ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
