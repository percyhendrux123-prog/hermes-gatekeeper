"""One STOP list for everything that sends: Gatekeeper in every profile, the send door, your own scripts.

Gatekeeper's own records belong to one profile, and a script that sends by itself reads none of them. This
is one file beside them: a line per written form of each person who said STOP, as a hash, with the time. It
only grows. A list that is set but can't be read stops the send.

  python3 -m gatekeeper.stoplist new   ~/.hermes/stop-list.jsonl
  python3 -m gatekeeper.stoplist add   ~/.hermes/stop-list.jsonl +15555550100
  python3 -m gatekeeper.stoplist check ~/.hermes/stop-list.jsonl +15555550100     (or: chat-id:72)

``check`` ends with 0 when none of them said STOP, 3 when somebody did, 2 when it can't tell. A sending
script goes on only at 0.
"""
from datetime import datetime, timezone
import fcntl
import json
import os
import stat
import sys
import time

from .approval import BindingError, chat_members, handle_forms, recipient_forms
from .storage import is_address, suppression_id

MAX_LIST = 32 * 1024 * 1024
LOCK_S = 5.0


class Unreadable(Exception):
    """The list is set but can't be read or written. Nothing may be sent."""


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


def add(path, who, source="owner"):
    keys = ids(forms(who))
    if not keys:
        raise Unreadable("that is not a number, email or handle")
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
        handle.write(line.encode())
        handle.flush()
        os.fsync(handle.fileno())


def stopped(path, keys):
    """True when one of these ids is on the list. A damaged line may hide a STOP, so it raises."""
    try:
        fd = os.open(_path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_LIST:
                raise Unreadable("the STOP list is not a file the gate can read")
            for raw in handle:
                if raw.strip() and keys & set(json.loads(raw)["ids"]):
                    return True
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Unreadable("the STOP list can't be read") from exc
    return False


def check(path, who):
    """True when this person, or anyone in this chat (``chat-id:72``, ``chat-guid:...``), said STOP."""
    kind, _, value = who.partition(":")
    if kind in {"chat-id", "chat-guid", "chat-identifier"}:
        try:
            people = chat_members(kind[5:], value)
        except BindingError as exc:
            raise Unreadable("nobody in that chat can be read") from exc
    else:
        people = [who]
    return stopped(path, set().union(*(ids(forms(p)) for p in people)))


def main(argv):
    try:
        if len(argv) == 2 and argv[0] == "new":
            new(argv[1])
            print("Made an empty STOP list.")
            return 0
        if len(argv) == 3 and argv[0] == "add":
            add(argv[1], argv[2])
            print("Added. Nothing that reads this list sends to them again.")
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
    print("usage: new <list> | add <list> <who> | check <list> <who or chat-id:N> ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
