"""A held send can go once, with the approver's yes; an unapproved one stays blocked.

Two narrow ways past a block, both owner-configured and both off by default:

* ``owner_targets``: a send whose every executed recipient is the owner's own channel (his push,
  his own chat id or number) passes without an ask. The body is not inspected; the recipient is.
* An approval in the shared ledger (``approvals_ledger``, written by the front-desk plugin):
  an ``ask`` row of class ``send`` whose evidence carries ``send_key:<key>`` for this exact call, a
  ``verdict`` row ``approve`` from the approver profile on an ask it did not file (or the owner's own
  ``owner_answer`` approve on a forwarded ask), not older than ``approval_ttl_hours``, and not used
  before. One approval = one execution; the use is recorded in Gatekeeper's own database.

The key binds the exact command text, the tool's workdir and the bytes of every body file it names,
so an edited command or a swapped body file needs a new ask. Only plain shell sends can bind: a body
file is named as ``$(cat /abs/file)``, ``--file /abs``, ``-f /abs``, ``--upload /abs`` or
``--attachment /abs``; any other substitution, ``$VAR``, backtick, pipe, input redirect, relative or
``~`` path, or a send run inside code is unbindable and stays blocked.

Verdict rows count only when signed (HMAC-SHA256, key file ``approvals_key``, written by front-desk),
and the signed verdict itself names the send_key, so a forged or edited ledger row approves nothing. A suppression (STOP) is never overridden. Nothing here sends; the host runs the approved call.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import time
from datetime import date, datetime
from pathlib import Path, PurePosixPath

from .storage import is_address
from .shellscan import (CODE_MENTION, CODE_RUNNERS, MENTION, SHELL_STRING_RUNNERS, SHELLS, _base,
                        _is_send_words, _owner_program, _segments, _split_heredocs, _strip_prefix,
                        _substitutions, executes_send, gws_send_kind)

# a bound path is plain characters only, so the shell cannot glob or brace-expand it
_PATH_OK = re.compile(r"/[A-Za-z0-9_./-]+")
_SUB_CAT = re.compile(r"""^\s*cat\s+(["']?)(/[A-Za-z0-9_./-]+)\1\s*$""")
_FILE_FLAGS = {"--file", "-f", "--upload", "--attachment", "--body-file", "-a", "--attach"}
# Long options a parser may accept abbreviated (argparse, gws): any prefix of these names a file.
_FILE_LONG = ("--file", "--upload", "--attachment", "--attach", "--body-file")
# Every program may take a file in the message text itself (hermes: MEDIA:<path>).
_MEDIA = re.compile(r"MEDIA:", re.I)
_KNOWN_LONG = {"--body", "--text", "--to", "--cc", "--bcc", "--subject", "--from", "--chat-id", "--service",
               "--format", "--json", "--profile", "--quiet", "--html", "--thread-id", "--message-id"}
# The row format shared with front-desk. Both sides carry the number, so a switch can refuse a pair that differs.
APPROVALS_CONTRACT = 2
MAX_FILE = 4 * 1024 * 1024
MAX_COMMAND = 20_000
MAX_SCAN = 1024 * 1024  # text searched for numbers and addresses


class BindingError(ValueError):
    """The call names a body the gate cannot pin down, so no approval can bind to it."""


def _scan_quotes(command):
    """(unquoted text, text outside single quotes); backslash escapes honoured outside single quotes."""
    unquoted, unsingle, quote, i = [], [], None, 0
    while i < len(command):
        c = command[i]
        if quote is None:
            if c == "\\" and i + 1 < len(command):
                unsingle.append(command[i:i + 2])
                i += 2
                continue
            if c in "'\"":
                quote = c
            else:
                unquoted.append(c)
            if c != "'":
                unsingle.append(c)
        elif quote == "'":
            if c == "'":
                quote = None
        else:  # inside double quotes: $ and ` still expand
            if c == "\\" and i + 1 < len(command):
                unsingle.append(command[i:i + 2])
                i += 2
                continue
            if c == '"':
                quote = None
            unsingle.append(c)
        i += 1
    if quote is not None:
        raise BindingError("unbalanced quotes")
    return "".join(unquoted), "".join(unsingle)


def _hash_file(written):
    if not _PATH_OK.fullmatch(written or "") or "/../" in written + "/":
        raise BindingError(f"body file '{written}' must be an absolute path of letters, digits, _ . / - only")
    if not os.path.isfile(written):
        raise BindingError(f"body file '{written}' is not readable from the gate")
    if os.path.getsize(written) > MAX_FILE:
        raise BindingError(f"body file '{written}' is over 4 MB")
    with open(written, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _starts_like_an_option(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(1) == b"-"
    except OSError:
        return True


def body_files(command, cwd=None):
    """[(as written, sha256 of bytes)] for each body file a plain send names. Raises BindingError
    for anything whose bytes the gate cannot pin at approval time (allow-list)."""
    unquoted, unsingle = _scan_quotes(command)
    if "`" in unsingle:
        raise BindingError("backticks cannot bind; write the body to a file and use $(cat /abs/file)")
    if "$(" in unquoted:
        raise BindingError('put double quotes around it: "$(cat /abs/file)". Without them the file can add options')
    out = []
    rest = unsingle
    for inner in _substitutions(unsingle):
        m = _SUB_CAT.match(inner)
        if not m:
            raise BindingError("only $(cat <absolute path>) can carry a body; other substitutions cannot bind")
        out.append((m.group(2), _hash_file(m.group(2))))
        if _starts_like_an_option(m.group(2)):
            raise BindingError("the message file starts with '-', so it can be read as an option; start it with a word")
        rest = rest.replace("$(" + inner + ")", "", 1)
    if "$" in rest:
        raise BindingError("$VARIABLE in a send cannot bind; spell the value out")
    # the shell expands unquoted glob, brace, tilde and history characters after approval,
    # so a file created later could change the recipient or body under the same key.
    m = re.search(r"[*?\[\]{}~!]", unquoted)
    if m:
        raise BindingError(f"unquoted '{m.group(0)}' expands in the shell and cannot bind; quote the value")
    # a chat binds only when the gate can read who is in it (STOP check)
    for words in executed_sends(command)[0]:
        for kind, value in named_chats(words):
            chat_members(kind, value)
    if re.search(r"[\"']raw[\"']\s*:", command) and _decode_raws(command) is None:
        raise BindingError("a raw (base64) gws message body the gate cannot decode cannot be checked; "
                           "use gws gmail +send --to ...")
    if re.search(r"(?<!<)<(?!<)|\|", unquoted):
        raise BindingError("a pipe or input redirect cannot bind; use $(cat /abs/file)")
    if _MEDIA.search(command):
        raise BindingError("MEDIA:<path> attachments cannot bind; attach with --file /abs/file")
    try:
        words = shlex.split(command, comments=False, posix=True)
    except ValueError as exc:
        raise BindingError(str(exc)) from None
    gws = any(PurePosixPath(w).name == "gws" for w in words)
    for i, w in enumerate(words):
        flag, eq, inline = w.partition("=")
        if flag in _FILE_FLAGS:
            if not eq and i + 1 >= len(words):
                raise BindingError(f"{flag} has no value")
            value = inline if eq else words[i + 1]
            if value == "-":
                raise BindingError("a body read from stdin cannot bind")
            out.append((value, _hash_file(value)))
        elif flag.startswith("--") and len(flag) > 2 and flag not in _KNOWN_LONG \
                and any(f.startswith(flag) for f in _FILE_LONG):
            raise BindingError(f"abbreviated option {flag}: spell the file option out in full")
        elif gws and (w.startswith("@") or (eq and inline.startswith("@"))):
            # gws reads a value from @file : hash that file like --file
            path = (inline if eq and inline.startswith("@") else w)[1:]
            out.append(("@" + path, _hash_file(path)))
        elif re.fullmatch(r"-[fa]\S+", w):
            raise BindingError(f"{w[:2]} with an attached value: write it as {w[:2]} /abs/file")
    for written, _ in out:  # a raw message in a bound file must decode, or STOP can't see it
        try:
            with open(written.lstrip("@"), "rb") as fh:
                text = fh.read(MAX_FILE).decode("utf-8", "replace")
        except OSError:
            continue
        if _MEDIA.search(text):
            raise BindingError(f"the file {written} has MEDIA: in it, which attaches another file; attach that with --file /abs/file")
        if re.search(r"[\"']raw[\"']\s*:", text) and _decode_raws(text) is None:
            raise BindingError(f"raw message in {written} cannot be decoded; use gws gmail +send --to ...")
    return out


_RAW = re.compile(r"[\"']raw[\"']\s*:\s*[\"']([A-Za-z0-9_\-+/=\s]*)[\"']")


def _decode_raws(text):
    """Decoded RFC 822 text of every gmail "raw" value in `text`; None if one does not decode."""
    import base64
    out = []
    for m in _RAW.finditer(str(text or "")):
        b = re.sub(r"\s", "", m.group(1))
        try:
            out.append(base64.urlsafe_b64decode(b.replace("+", "-").replace("/", "_") + "=" * (-len(b) % 4))
                       .decode("utf-8", "replace"))
        except Exception:
            return None
    if re.search(r"[\"']raw[\"']\s*:", str(text or "")) and not out:
        return None
    return "\n".join(out)


def plain_send(command):
    """The command's send word-list when it runs sends only at shell level (no code, heredoc to an
    interpreter or substitution that sends); raises BindingError otherwise."""
    sends, opaque = executed_sends(command)
    if opaque:
        raise BindingError("the send runs inside code or a substitution; run it as a plain imsg/hermes/gws "
                           "command so the approval covers what actually goes")
    return sends


_BATCH = {"tool_call": ("calls", "name", "arguments"), "parallel": ("tool_uses", "recipient_name", "parameters")}
_VOLATILE_TERMINAL_ARGS = {"timeout"}


def _payload(tool_name, args, depth=0):
    name = tool_name.rsplit(".", 1)[-1] if isinstance(tool_name, str) else ""
    if depth > 8:
        raise BindingError("batch nested too deep to bind")
    if name == "terminal":
        if not isinstance(args, dict) or not isinstance(args.get("command"), str):
            raise BindingError("terminal call without a command string")
        command = args["command"]
        if len(command) > MAX_COMMAND:
            raise BindingError(f"the command is over {MAX_COMMAND} characters; put the message in a file")
        one_command(command)
        if len(plain_send(command)) != 1:
            raise BindingError("an approval covers exactly one send")
        # every argument that can change what runs is bound (all but the timeout)
        extra = {k: v for k, v in args.items() if k not in {"command", "workdir"} | _VOLATILE_TERMINAL_ARGS}
        return ["terminal", command, str(args.get("workdir") or ""), body_files(command), extra]
    if name in _BATCH:
        raise BindingError("an approval covers one send; make the call on its own, not in a batch")
    return [name, args]


def one_command(command):
    """An approval covers one plain command: nothing before it that could swap a file, nothing after it,
    no loop, no pipe."""
    command = command.strip()
    for inner in _substitutions(command):
        if _SUB_CAT.match(inner):
            command = command.replace("$(" + inner + ")", "BODY", 1)
    unquoted, _ = _scan_quotes(command)
    if re.search(r"[;&|<>(){}\n#]", unquoted):
        raise BindingError("the send must be the whole command: no other command, loop, pipe or redirect with it")


def exact(tool_name, args):
    """What the approver has to read, as text: the command, or target and message for a send tool."""
    if tool_name.rsplit(".", 1)[-1] == "terminal":
        return str(args.get("command") or "").strip()
    return f"{args.get('target')}\n{args.get('message')}".strip()


class Covered(tuple):
    """What an approval has to cover, with the command itself for a standing approval's word-for-word check."""
    command = None


def covered(tool_name, args):
    """(sha256 of that text, {file: sha256}) as front-desk puts them in the signed verdict."""
    files = {}
    if tool_name.rsplit(".", 1)[-1] == "terminal":
        files = {written.lstrip("@"): digest for written, digest in body_files(args["command"])}
    out = Covered((hashlib.sha256(exact(tool_name, args).encode("utf-8")).hexdigest(), files))
    out.command = args["command"] if tool_name.rsplit(".", 1)[-1] == "terminal" else None
    return out


def send_key(tool_name, args, cwd=None):
    """24 hex chars binding the exact call (and its body files). Raises BindingError."""
    payload = _payload(tool_name, args)
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


# ---- owner channel ---------------------------------------------------------------------------

def _norm_target(value):
    """Full normalized phone (tel:+<country><number>, US default) or the lowercased handle."""
    value = str(value or "").strip().lower()
    digits = re.sub(r"\D", "", value)
    if re.fullmatch(r"\+?[\d\s().-]{7,}", value) and len(digits) >= 10:
        if len(digits) == 10 and not value.startswith("+"):
            digits = "1" + digits
        return "tel:+" + digits
    return value


_IMSG_VALUE = {"--to", "--chat-id", "--text", "--file", "--service"}  # no --region
_OWNER_PROGRAMS = {"imsg": "imsg", "/opt/homebrew/bin/imsg": "imsg", "hermes": "hermes"}
_IMSG_FLAGS = {"--no-sms-fallback", "-v", "--verbose", "--json", "-j", "--json-output", "--jsonOutput"}
_HERMES_VALUE = {"-t", "--to", "-s", "--subject", "-f", "--file"}
_HERMES_FLAGS = {"-q", "--quiet", "--json"}
_UNSAFE_UNQUOTED = set(";&|<>(){}\n#")


_OWNER_SUFFIX = re.compile(r"(?<!\s)(?:\s{1,8}2>&1)?(?:\s{0,8}\|\s{0,8}(?:tail|head)(?:\s{1,8}-n)?(?:\s{1,8}-?\d{1,9})?)?\s{0,8}\Z")


def _owner_send_target(command):
    """The one recipient of a single plain `imsg send` / `hermes send` command, else None.
    Allow-list: no operators, compound words, substitutions, variables or extra
    commands; only known flags; exactly one recipient flag. Two harmless shapes are allowed: a
    body read as "$(cat /abs/file)" and a trailing `2>&1 | tail -N` (output trimming)."""
    if len(command) > MAX_COMMAND:
        return None
    command = _OWNER_SUFFIX.sub("", command.strip(), count=1)
    try:
        if "$(" in _scan_quotes(command)[0]:
            return None  # unquoted, the file could add a recipient
    except BindingError:
        return None
    for inner in _substitutions(command):
        body = _SUB_CAT.match(inner)
        if body:
            if _starts_like_an_option(body.group(2)):
                return None
            command = command.replace("$(" + inner + ")", "BODY", 1)
    try:
        unquoted, unsingle = _scan_quotes(command)
    except BindingError:
        return None
    if _UNSAFE_UNQUOTED & set(unquoted) or "$" in unsingle or "`" in unsingle:
        return None
    try:
        words = shlex.split(command, posix=True)
    except ValueError:
        return None
    if len(words) < 2:
        return None
    program = _OWNER_PROGRAMS.get(words[0])  # bare name or the installed path only
    if program == "imsg" and words[1] == "send":
        values, flags, rest = _IMSG_VALUE, _IMSG_FLAGS, words[2:]
        recipient_flags = {"--to", "--chat-id"}
    elif program == "hermes" and words[1] == "send":
        values, flags, rest = _HERMES_VALUE, _HERMES_FLAGS, words[2:]
        recipient_flags = {"-t", "--to"}
    else:
        return None
    seen, positional, i = [], 0, 0
    while i < len(rest):
        w = rest[i]
        flag, eq, inline = w.partition("=")
        if w.startswith("-") and flag in values:
            value = inline if eq else (rest[i + 1] if i + 1 < len(rest) else None)
            if value is None or value.startswith("-"):
                return None  # --text --chat-id=99: never guess which flag a parser takes
            if flag in recipient_flags:
                seen.append((flag, value))
            i += 1 if eq else 2
        elif w in flags:
            i += 1
        elif w.startswith("-"):
            return None  # --chat-guid, --chat-identifier, --mention, -l ... : not on the allow-list
        else:
            positional += 1
            if program == "imsg" or positional > 1:
                return None
            i += 1
    if len(seen) != 1:
        return None
    flag, value = seen[0]
    if flag == "--chat-id":
        return "chat:" + value.strip()
    return _norm_target(value) or None


def executed_sends(command):
    """(list of send word-lists at shell level, opaque) — opaque when a send may run inside code,
    a heredoc to an interpreter, or a command substitution, where no recipient can be read."""
    text = command.replace("\\\n", "")
    shell_text, docs = _split_heredocs(text)
    opaque = False
    runners = SHELLS | SHELL_STRING_RUNNERS | CODE_RUNNERS
    for owner, body in docs:
        if _owner_program(owner) & runners and (MENTION.search(body) or CODE_MENTION.search(body)):
            opaque = True
    for inner in _substitutions(shell_text):
        if executes_send(inner, 1):
            opaque = True
    sends = []
    try:
        segments = _segments(shell_text)
    except ValueError:
        return [], True
    for raw in segments:
        words = _strip_prefix(raw)
        if not words:
            continue
        if _is_send_words(words):
            sends.append(words)
        elif _base(words[0]) in runners and executes_send(shlex.join(words), 1):
            opaque = True
    return sends, opaque


def owner_words(words, owner_targets):
    """The same test for a send met inside a script, from its words. The text may be unknown."""
    try:
        target = _owner_send_target(shlex.join(words))
    except Exception:
        return False
    return target is not None and target in {_norm_target(t) for t in owner_targets}


def handle_forms(value):
    """The written forms of a handle that is not a number or email: with and without channel and @."""
    raw = str(value).strip()
    bare = raw.split(":", 1)[1] if re.match(r"[a-z][a-z0-9_-]{0,63}:", raw) else raw
    group = re.fullmatch(r"((?:telegram|discord|slack):-?\w+):[0-9.]+", raw)  # a topic or thread belongs to its group
    return list(dict.fromkeys(f for f in (raw, bare, bare.lstrip("@"), "@" + bare.lstrip("@"), group.group(1) if group else "")
                              if f.strip("@")))


_TARGET_FLAGS = {"--to", "-t", "--handle", "--cc", "--bcc", "--chat-identifier", "--chat-guid"}


def handles(tool_name, args):
    """Targets of a terminal send that are neither a number nor an email, so a STOP kept under a
    number can't be compared with them. Raises BindingError for a send that shows no target."""
    name = tool_name.rsplit(".", 1)[-1] if isinstance(tool_name, str) else ""
    if name in _BATCH and isinstance(args, dict):
        field, name_key, args_key = _BATCH[name]
        return [h for c in args.get(field) or [] if isinstance(c, dict) for h in handles(c.get(name_key), c.get(args_key))]
    if name != "terminal" or not isinstance(args, dict):
        return []
    out = []
    for words in executed_sends(str(args.get("command") or ""))[0]:
        rest, found = words[1:], []
        for i, w in enumerate(rest):
            flag, eq, inline = w.partition("=")
            if flag.startswith("--chat"):
                continue
            if flag in _TARGET_FLAGS or (flag.startswith("--") and len(flag) > 2 and "--to".startswith(flag)):
                found.append(inline if eq else rest[i + 1] if i + 1 < len(rest) else "")
        for kind, value in named_chats(words):
            found.extend(chat_members(kind, value))
        if _base(words[0]) == "gws":
            kind = gws_send_kind(words)
            if kind == "draft" or any(w in {"+reply", "+reply-all"} for w in words):
                raise BindingError("a reply or a saved draft names no recipient; use gws gmail +send --to ...")
            if not found and kind == "message":
                continue  # recipients() reads the message's own To, Cc and Bcc
        if not [f for f in found if f.strip()]:
            raise BindingError("the send names no recipient; spell out who it goes to")
        for value in found:
            for part in re.split(r"[,;](?![-+])", value) if "@" in value or "," in value else [value]:
                part = re.sub(r"^.*<([^<>]+)>\s*$", r"\1", part.strip())
                bare = _CHANNEL_PREFIX.sub("", part)
                guid = re.sub(r"^(?:iMessage|SMS|RCS|any);[-+];", "", bare, flags=re.I)
                if part and not is_address(guid) and not re.fullmatch(r"\+?\d{10,15}@[\w.-]+", guid):
                    out.append(part)
    return out


def owner_only(tool_name, args, owner_targets):
    """True when the call is one plain send to one of the owner's own channels."""
    if not owner_targets:
        return False
    name = tool_name.rsplit(".", 1)[-1] if isinstance(tool_name, str) else ""
    if name != "terminal" or not isinstance(args, dict) or not isinstance(args.get("command"), str):
        return False
    owners = {_norm_target(t) for t in owner_targets}
    try:
        target = _owner_send_target(args["command"])
    except Exception:
        return False
    return target is not None and target in owners


def recipients(tool_name, args):
    """Normalized recipients of a plain terminal send (for the STOP check before a release)."""
    out = []
    name = tool_name.rsplit(".", 1)[-1] if isinstance(tool_name, str) else ""
    if name in _BATCH and isinstance(args, dict):  # STOP is checked on every batch entry
        field, name_key, args_key = _BATCH[name]
        for c in args.get(field) or []:
            if isinstance(c, dict):
                out.extend(recipients(c.get(name_key), c.get(args_key)))
        return out
    if name != "terminal" or not isinstance(args, dict):
        return out
    try:
        sends, _ = executed_sends(str(args.get("command") or ""))
    except Exception:
        return out
    command = str(args.get("command") or "")
    for words in sends:
        rest = words[1:]
        for i, w in enumerate(rest):
            flag, eq, inline = w.partition("=")
            if flag in {"--to", "-t", "--handle", "--cc", "--bcc", "--chat-identifier", "--chat-guid",
                        "--mention"} or (
                    flag.startswith("--") and len(flag) > 2 and "--to".startswith(flag)):
                value = inline if eq else (rest[i + 1] if i + 1 < len(rest) else "")
                if value:
                    out.extend(recipient_forms(value))
    for words in sends:
        for kind, value in named_chats(words):  # STOP applies to everyone in the chat
            for member in chat_members(kind, value):
                out.extend(recipient_forms(member))
    if sends:
        # also every email and phone-like token anywhere in the command and its bound
        # files ("Bob <a@b.co>", --to=..., JSON bcc, whatsapp JIDs, fullwidth digits), so STOP holds
        # an approved send whatever form the recipient was written in.
        texts = [command]
        try:
            for written, _ in body_files(command):
                with open(written.lstrip("@"), "rb") as fh:
                    texts.append(fh.read(MAX_FILE).decode("utf-8", "replace"))
        except (OSError, BindingError):
            raise BindingError("a file of the send can't be read") from None
        for text in texts:
            out.extend(contact_tokens(text))
    seen, uniq = set(), []
    for f in out:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


CHAT_DB = os.environ.get("GATEKEEPER_CHAT_DB") or os.path.expanduser("~/Library/Messages/chat.db")


def named_chats(words):
    """[(kind, value)] for every option of one send that names a chat: id, guid or identifier. The words
    are the ones the shell makes, so quotes inside an option change nothing."""
    out = []
    for i, w in enumerate(words):
        flag, eq, inline = w.partition("=")
        if flag.startswith("--chat"):
            kind = next((k for k in ("id", "guid", "identifier") if flag == "--chat-" + k), "unknown")
            out.append((kind, inline if eq else words[i + 1] if i + 1 < len(words) else ""))
    return out


def _chat_rows(value, db=None, kind="id"):
    """(the chat's own identifiers, its members' handles with None for one whose row is gone), read-only."""
    import sqlite3
    column = {"id": "ROWID", "guid": "guid", "identifier": "chat_identifier"}.get(kind)
    if column is None or not str(value) or kind == "id" and not re.fullmatch(r"[0-9]{1,18}", str(value)):
        return [], []
    try:
        con = sqlite3.connect(f"file:{db or CHAT_DB}?mode=ro", uri=True, timeout=3)
        try:
            chats = con.execute(f"SELECT ROWID, chat_identifier FROM chat WHERE {column}=?",
                                (int(value) if kind == "id" else str(value),)).fetchall()
            rows = []
            for chat in chats:
                rows += con.execute("SELECT h.id FROM chat_handle_join j LEFT JOIN handle h ON h.ROWID=j.handle_id "
                                    "WHERE j.chat_id=?", (chat[0],)).fetchall()
        finally:
            con.close()
    except Exception:
        return [], []
    return [str(c[1]) for c in chats if c[1]], [str(r[0]) if r[0] else None for r in rows]


def chat_handles(value, db=None, kind="id"):
    """Numbers, emails and identifiers in one Messages chat; [] when it can't be read or isn't found."""
    named, members = _chat_rows(value, db, kind)
    return sorted({m for m in named + members if m})


def chat_members(kind, value):
    """Everyone in a chat a send names, as numbers and emails. BindingError when one of them can't be named."""
    named, rows = _chat_rows(value, kind=kind)
    if any(m is None or not is_address(m) for m in rows):
        raise BindingError(f"--chat-{kind}: somebody in that chat has no number or email the gate can check for a STOP")
    members = [m for m in named + rows if is_address(m)]
    direct = re.sub(r"^(?:iMessage|SMS|RCS|any);-;", "", str(value), flags=re.I)
    if kind != "id" and is_address(direct):
        members.append(direct)
    if not members:
        raise BindingError(f"--chat-{kind}: the gate cannot read who is in that chat; use --to <number or email>")
    return sorted(set(members))


# Bounded and anchored, so a long run of letters, digits or blanks is read once.
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}")
_PHONE = re.compile(r"(?<!\d)\+?\d(?:[\s()._/-]{0,4}\d){9,14}(?!\d)")


def _ascii_digits(text):
    """Digits of any script as 0-9 (NFKC folds fullwidth ones only)."""
    import unicodedata
    return "".join(str(unicodedata.digit(c)) if not c.isascii() and unicodedata.digit(c, None) is not None else c
                   for c in unicodedata.normalize("NFKC", str(text)))


def contact_tokens(text):
    """Every recipient form of each email and phone-like token in free text."""
    text = _ascii_digits(str(text or ""))
    if len(text) > MAX_SCAN:
        raise BindingError("a message file is too long to check for numbers and addresses")
    raw = _decode_raws(text)
    if raw:
        text += "\n" + raw  # To/Cc/Bcc inside a base64 gmail raw message
    out = []
    for m in _EMAIL.finditer(text):
        addr = m.group(0)
        out += [addr, addr.lower()]
        local = addr.split("@", 1)[0]
        if re.fullmatch(r"\+?\d{10,15}", local):
            out.extend(recipient_forms(local))
    for m in _PHONE.finditer(text):
        tok = m.group(0).strip()
        if 10 <= len(re.sub(r"\D", "", tok)) <= 15:
            out.extend(recipient_forms(tok))
    return out


_CHANNEL_PREFIX = re.compile(r"^(?:tel|sms|imessage|signal|whatsapp|telegram|mailto|iMessage|SMS)\s*:\s*", re.I)


def recipient_forms(value):
    """Every form of one recipient a STOP may be stored under: as written, without a
    channel prefix, and for phone numbers the +1 E.164 form, the bare 10 digits and 1+10 digits."""
    raw = str(value).strip()
    bare = _ascii_digits(_CHANNEL_PREFIX.sub("", raw))
    forms = [raw, bare]
    for part in re.split(r"[,;]", bare):
        part = part.strip()
        if not part:
            continue
        forms.append(part)
        digits = re.sub(r"\D", "", part)
        if re.fullmatch(r"\+?[\d\s()._/-]{7,}", part) and len(digits) >= 10:
            ten = digits[-10:]
            full = digits if (part.startswith("+") or len(digits) > 10) else "1" + digits
            forms += ["+" + full, full, ten, "+1" + ten, "1" + ten]
        made = re.fullmatch(r"\+?(\d{10,15})(?::\d{1,3})?@.+", part)  # 1202...@s.whatsapp.net is that number
        if made:
            forms += recipient_forms(made.group(1))
    seen, out = set(), []
    for f in forms:
        if f and f not in seen:
            seen.add(f)
            out.append(f)
    return out


# ---- ledger approvals ------------------------------------------------------------------------

def _rows(path):
    path = Path(_expand(str(path)))
    if not path.is_file():
        return []
    rows = []
    with open(path, "rb") as handle:
        for raw in handle:
            try:
                row = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if isinstance(row, dict):
                rows.append(row)
    return rows


def _expand(path):
    return os.path.expanduser(os.path.expandvars(path))


def load_key(path):
    """The ledger signing key (bytes) or None. A missing, empty or world-readable key verifies nothing."""
    if not path:
        return None
    p = Path(_expand(str(path)))
    try:
        if not p.is_file() or p.is_symlink() or (p.stat().st_mode & 0o077):
            return None
        data = p.read_bytes().strip()
    except OSError:
        return None
    return data if len(data) >= 32 else None


def signature(row, key):
    """HMAC-SHA256 over the row without its sig, canonical JSON (same as front-desk approvals.sign)."""
    body = {k: v for k, v in row.items() if k != "sig"}
    blob = json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hmac.new(key, blob.encode("utf-8"), hashlib.sha256).hexdigest()


def _signed(row, key):
    sig = row.get("sig")
    return isinstance(sig, str) and key is not None and hmac.compare_digest(sig, signature(row, key))


_ANSWER = re.compile(r"(yes|no)[,:]?[ \t]+(ASK-[0-9a-f]{8})[.!]?", re.I)


def says_yes(quote, ask_id):
    """The owner's whole message is plain answers, one a line, and one of them is yes to this ask. The same
    rule as front-desk's, checked again here."""
    said = {}
    for line in str(quote or "").splitlines():
        m = _ANSWER.fullmatch(line.strip())
        if line.strip() and (m is None or m.group(2).upper() in said):
            return False
        if m:
            said[m.group(2).upper()] = m.group(1).lower()
    return said.get(ask_id.upper()) == "yes"


def standing_sha256(rule):
    return hashlib.sha256(json.dumps(rule, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def fits_rule(command, words):
    """Is this the command of a standing approval, word for word? Only two words may differ: ``<file>``, a plain
    absolute path, and ``<text>``, one word that can't be read as an option."""
    try:
        said = shlex.split(command)
    except (ValueError, TypeError, AttributeError):
        return False
    if not isinstance(words, list) or not words or not all(isinstance(w, str) and w for w in words) or words[0] in {"<file>", "<text>"}:
        return False
    return len(said) == len(words) and all(
        bool(_PATH_OK.fullmatch(w)) and "/../" not in w + "/" if rule == "<file>" else bool(w.strip()) and not w.startswith("-") if rule == "<text>"
        else w == rule for w, rule in zip(said, words))


_HOURS = re.compile(r"((?:[01][0-9]|2[0-3]):[0-5][0-9])-((?:[01][0-9]|2[0-3]):[0-5][0-9])")
STANDING_TTL_H = 24  # front-desk counts one that is still waiting for a day, so it may not wait longer


def stands(verdict, answers, refused, command, now):
    """A send under a standing approval: the owner said yes to this exact rule, has not taken it back, it hasn't
    run out, it is within the rule's hours on this computer's clock, and the command is the rule's. How often it may
    be used is front-desk's part."""
    rule_ask = verdict.get("standing_ask")
    answer = answers.get(rule_ask) if isinstance(rule_ask, str) else None
    if not answer or rule_ask.upper() in refused or verdict.get("by") != "standing":
        return False
    rule = answer.get("standing")
    if (answer.get("row"), answer.get("by"), answer.get("verdict"), answer.get("class")) != ("owner_answer", "owner", "approve", "rules") \
            or not says_yes(answer.get("quote"), rule_ask) or not isinstance(rule, dict) or rule.get("class") != "send":
        return False
    digest = standing_sha256(rule)
    if digest != answer.get("standing_sha256") or digest != verdict.get("standing_sha256") or not rule.get("standing") \
            or rule["standing"] != verdict.get("standing"):
        return False
    try:
        here = datetime.fromtimestamp(now)
        if here.date() > date.fromisoformat(rule["ends"]) or float(answer["t"]) > float(verdict["t"]):
            return False
        if "hours" in rule:
            opens, closes = _HOURS.fullmatch(rule["hours"]).groups()
            if not opens <= here.strftime("%H:%M") < closes:
                return False
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    return fits_rule(command, rule.get("command"))


def find_approvals(ledger_path, key, *, approver="default", ttl_hours=24, now=None, sign_key=None, covers=None):
    """Ask ids with a live, signed approve for this send_key, oldest first (pure read).

    Only signed rows count, and the binding to the send comes from the signed verdict's own
    ``send_keys`` (the ask row is ignored). Self-approval counts only when front-desk
    marked it ``self_approved`` for an ask filed by a kanban worker."""
    now = time.time() if now is None else now
    if sign_key is None:
        return []
    marker = "send_key:" + key
    verdicts, answers, refused = {}, {}, set()
    for row in _rows(ledger_path):
        kind, ask_id = row.get("row"), row.get("ask_id")
        if not isinstance(ask_id, str) or not isinstance(kind, str) or not _signed(row, sign_key):
            continue
        if row.get("verdict") == "refuse":  # a no is final, whoever signed it and whenever it came
            refused.add(ask_id.upper())
        # The owner's answer row is named for him: ``owner_answer`` by ``owner`` (a renamed owner,
        # ``<name>_answer`` by ``<name>``, reads the same). The signature is what makes it count.
        if kind != "verdict" and not (kind.endswith("_answer") and row.get("by") == kind[:-7]):
            continue
        bucket = verdicts if kind == "verdict" else answers
        bucket.setdefault(ask_id, row)
    found = []
    for ask_id, verdict in verdicts.items():
        standing = verdict.get("verdict") == "standing"
        if ask_id.upper() in refused or verdict.get("class") != "send" or not standing and verdict.get("by") != approver:
            continue  # only the approver profile's verdicts on send asks count
        if marker not in [str(k) for k in verdict.get("send_keys") or []]:
            continue
        if covers is not None and (verdict.get("command_sha256"), verdict.get("files")) != tuple(covers):
            continue  # the approver read something else, whatever the title said
        if standing:
            if not stands(verdict, answers, refused, getattr(covers, "command", None), now):
                continue
            granted = float(verdict.get("t") or 0)
        elif verdict.get("verdict") == "approve":
            if any(k.endswith("_item") and v for k, v in verdict.items()):
                continue  # an item on the owner's own list (``owner_item``) needs his answer
            if verdict.get("from") == approver and not (verdict.get("self_approved") is True
                                                       and str(verdict.get("asker_task") or "").strip()):
                continue  # never its own ask, except a kanban worker's ask approved from the approver's own session
            granted = float(verdict.get("t") or 0)
        elif verdict.get("verdict") == "forward":
            answer = answers.get(ask_id)
            if not answer or answer.get("verdict") != "approve" or not says_yes(answer.get("quote"), ask_id):
                continue
            granted = float(answer.get("t") or 0)
        else:
            continue
        if 0 <= now - granted <= (min(ttl_hours, STANDING_TTL_H) if standing else ttl_hours) * 3600:
            found.append((granted, ask_id))
    return [a for _, a in sorted(found)]


def find_approval(ledger_path, key, **kw):
    hits = find_approvals(ledger_path, key, **kw)
    return hits[0] if hits else None


def use_once(ledger_path, ask_id):
    """Spend an approval for every profile that reads this ledger. False when it is spent already."""
    folder = Path(_expand(str(ledger_path)) + ".used")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ask_id):
        return False
    try:
        os.close(os.open(folder / ask_id, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    except FileExistsError:
        return False
    return True


def is_used(ledger_path, ask_id):
    return os.path.lexists(Path(_expand(str(ledger_path)) + ".used") / ask_id)


def ask_hint(key, rule, command="", tool="terminal"):
    # The approver reads the preview, and the approval counts only for exactly that text.
    what = "command" if tool == "terminal" else "target, a new line and the message"
    how = (f"write the exact {what}, and nothing else, to a preview file, then run {command} --class send "
           f"--target '<who>' --title '<what and why>' --evidence 'send_key:{key}' --preview-file <that file>"
           if command else
           f"call front_desk_escalate with kind approval_ask, class send, target, title, the exact {what} and nothing "
           f"else as preview, and evidence send_key:{key}")
    return (f"Gatekeeper: {rule}. Send blocked. To send it anyway, ask the approver: {how}. Park your card on the ASK "
            f"id, and after the approve verdict run the identical command once. "
            f"Changing the command or its body file needs a new ask.")
