"""A deliberately bounded classifier, not a shell parser or an egress firewall."""
import base64
from dataclasses import dataclass, field
from email import policy as email_policy
from email.parser import BytesParser
from email.utils import getaddresses
import json
from pathlib import PurePosixPath
import re
import shlex
import time

from . import programs
from .consent import channel_id
from .shellscan import MENTION, executes_send, gws_send_kind
from .storage import canonical_recipient


class Uninspectable(ValueError):
    """A recognized send cannot safely be evaluated."""


class Unread(Uninspectable):
    """A command runs program text that sends, or that the gate cannot read. ``str()`` is a fixed reason."""


@dataclass
class Context:
    """What the gate knows about the shell a call runs in. None in ``classify`` skips the program check."""
    cwd: str = ""
    trusted: dict = field(default_factory=dict)
    variables: dict = field(default_factory=dict)
    owner: object = None
    files: bool = True  # read script files
    pins: dict = field(default_factory=dict)
    until: float = field(default_factory=lambda: time.monotonic() + programs.SECONDS)  # one limit for the whole tool call


@dataclass(frozen=True)
class Send:
    channel: str
    recipient: str
    thread: str
    message: str


def target_parts(target):
    if not isinstance(target, str) or ":" not in target:
        raise ValueError("explicit target required")
    channel, recipient = target.split(":", 1)
    channel = channel_id(channel)
    thread = ""
    if channel in {"telegram", "discord", "slack"} and ":" in recipient:
        recipient, thread = recipient.split(":", 1)
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", thread):
            raise ValueError("invalid thread")
    if recipient.startswith("#"):
        raise ValueError("use stable ids, not directory names")
    return channel, canonical_recipient(recipient), thread


def native(args):
    if args.get("action", "send") == "list":
        return []
    if set(args) - {"target", "message", "action"} or args.get("action", "send") != "send":
        raise ValueError("unsupported send options")
    message = args.get("message")
    if not isinstance(message, str) or not message.strip():
        raise ValueError("literal message required")
    message.encode("utf-8")  # reject lone surrogates rather than approve different delivered text
    return [Send(*target_parts(args.get("target")), message)]


_PROGRAMS = {"imsg", "hermes", "hermes-agent", "hermes_cli", "hermes_cli.main"}
_PROFILE_FLAGS = {"-p", "--profile"}


def _locate_send(tokens):
    """Return (program index, send index) of the first recognized send, else None.

    Hermes accepts global options before a subcommand (``hermes -p NAME send``).
    ``-p/--profile`` selects only credentials and is understood; any other global
    option has unknown arity, so a ``send`` after it is refused rather than guessed.
    """
    for i, token in enumerate(tokens):
        program = PurePosixPath(token).name
        if program not in _PROGRAMS:
            continue
        if program == "imsg":
            if tokens[i + 1:i + 2] == ["send"]:
                return i, i + 1
            continue
        j = i + 1
        while j < len(tokens) and tokens[j].startswith("-"):
            if tokens[j] in _PROFILE_FLAGS:
                j += 2
            elif tokens[j].startswith("--profile="):
                j += 1
            elif "send" in tokens[j + 1:]:
                raise ValueError("unsupported global option before send")
            else:
                break
        if j < len(tokens) and tokens[j] == "send":
            return i, j
    return None


_GWS_HELPER_OPTS = {"--to", "--cc", "--bcc", "--subject", "--body", "--from", "--message-id", "--format",
                    "-a", "--attach", "--remove", "--sanitize"}
_GWS_HELPER_FLAGS = {"--html", "--no-original-attachments"}


def _addresses(values):
    out = []
    for _name, addr in getaddresses([v for v in values if v]):
        addr = addr.strip().lower()
        if not re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+", addr):
            raise ValueError("unparseable email recipient")
        out.append(addr)
    if not out:
        raise ValueError("email send without a visible recipient")
    return out


def _quote_aware_unsafe(command):
    """Expansion outside single quotes, or globbing/brace/tilde outside any quotes."""
    single = double = False
    for i, c in enumerate(command):
        if c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
        elif not single and c in "$`":
            return True
        elif not single and not double and c in "*?[]{}~\n\r":
            return True
    return False


def gws(command, tokens):
    """``gws gmail`` sends. Recipients must be literal and visible, else uninspectable.

    +send/+forward: --to/--cc/--bcc literals. users messages send: a literal --json body
    whose ``raw`` is the RFC 822 message; recipients from its To/Cc/Bcc headers.
    +reply/+reply-all (recipients implied by the thread), users drafts send (body not
    visible), --upload files and any shell wrapping are refused as uninspectable.
    """
    kind = gws_send_kind(tokens)
    if kind is None:
        return []
    lex = shlex.shlex(command.replace("\\\n", ""), posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    if any(t and set(t) <= set(";&|()<>") for t in lex) or _quote_aware_unsafe(command):
        raise ValueError("complex or expansion-bearing gws send")
    if PurePosixPath(tokens[0]).name != "gws" or tokens[1] != "gmail":
        raise ValueError("wrapped gws send")
    rest = tokens[2:]
    if kind == "draft":
        raise ValueError("draft send: recipients and body not visible")
    if kind == "helper":
        verb, options = rest[0], {}
        values = iter(rest[1:])
        for token in values:
            if token in _GWS_HELPER_FLAGS:
                continue
            if token not in _GWS_HELPER_OPTS:
                raise ValueError("unsupported gws option")
            value = next(values)
            options.setdefault(token, []).append(value)
        if verb in {"+reply", "+reply-all"}:
            raise ValueError("reply recipients come from the thread and are not visible")
        recipients = _addresses(options.get("--to", []) + options.get("--cc", []) + options.get("--bcc", []))
        body = (options.get("--body") or [""])[-1]
        if verb == "+send" and not body.strip():
            raise ValueError("literal body required")
        message = body if body.strip() else "[forwarded message]"
    else:
        options = {}
        values = iter(rest[3:])
        for token in values:
            if token in {"--params", "--json", "--format"}:
                if token in options:
                    raise ValueError("duplicate option")
                options[token] = next(values)
            else:
                raise ValueError("unsupported gws option")  # --upload and friends: file not inspected
        payload = json.loads(options["--json"])
        raw = payload["raw"]
        if not isinstance(raw, str):
            raise ValueError("raw message required")
        parsed = BytesParser(policy=email_policy.default).parsebytes(
            base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        recipients = _addresses([str(parsed.get(h, "")) for h in ("To", "Cc", "Bcc")])
        part = parsed.get_body(preferencelist=("plain", "html"))
        message = part.get_content() if part is not None else ""
        if not message.strip():
            raise ValueError("literal body required")
    message.encode("utf-8")
    return [Send("email", canonical_recipient(r), "", message) for r in dict.fromkeys(recipients)]


def _check(found, context):
    reason, pins = found
    if reason:
        raise Unread(reason)
    context.pins.update(pins)


def terminal(args, context=None):
    command = args.get("command")
    if not isinstance(command, str):
        raise ValueError("invalid terminal input")
    try:
        if not executes_send(command):
            # Send words only as data (grep, quoted text, a heredoc to a file). What the command
            # hands to an interpreter still has to be read: variables, stdin, encodings, files.
            if context is not None:
                workdir = args.get("workdir")
                _check(programs.scan(command, cwd=workdir if isinstance(workdir, str) and workdir else context.cwd,
                                     trusted=context.trusted, variables=context.variables, owner=context.owner,
                                     files=context.files, until=context.until), context)
            return []
    except RecursionError:
        pass
    normalized = command.replace("\\\n", "")
    stripped = normalized.replace("'", "").replace('"', "")
    raw_match = re.search(r"\b(?:imsg|hermes)\s+send\b", stripped)
    gws_mentioned = bool(re.search(r"\bgws\b", stripped)) and bool(MENTION.search(stripped))
    try:
        tokens = shlex.split(normalized)
    except ValueError:
        if gws_mentioned:
            raise ValueError("invalid recognized command")
        if raw_match or re.search(r"\b(?:imsg|hermes(?:-agent)?|hermes_cli(?:\.main)?)\b.*\bsend\b", stripped, re.S):
            raise ValueError("invalid recognized command")
        return []
    if tokens and gws_send_kind(tokens):
        return gws(normalized, tokens)
    if gws_mentioned and not _locate_send(tokens) and not raw_match:
        raise ValueError("wrapped gws send")  # cd && gws ..., heredoc script, $(...)
    located = _locate_send(tokens)
    if located is None and not raw_match:
        # executes_send() already found a send in an executed position (a heredoc to an
        # interpreter, $(...), xargs, ...) that the literal parser cannot read.
        raise ValueError("send in a wrapped or code position")
    lex = shlex.shlex(normalized, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    syntax = list(lex)
    if any(token and set(token) <= set(";&|()<>") for token in syntax) or any(c in command for c in "$`\n\r*?[]{}~"):
        raise ValueError("complex or expansion-bearing recognized shell command")
    if located is None or located[0] != 0 or len(tokens) <= located[1] + 1:
        raise ValueError("wrapped send")
    program = PurePosixPath(tokens[0]).name
    rest = tokens[located[1] + 1:]
    if program != "imsg" and rest[0] in {"--list", "-l"} and len(rest) in {1, 2}:
        return []
    options, positional = {}, []
    values = iter(rest)
    allowed = {"--to", "--text", "--service"} if program == "imsg" else {"--to", "-t"}
    for token in values:
        if token.startswith("-"):
            if token not in allowed:
                raise ValueError("unsupported send option")
            name = "--to" if token == "-t" else token
            if name in options:
                raise ValueError("duplicate option")
            options[name] = next(values)  # missing values fail closed
        else:
            positional.append(token)
    if program != "imsg":
        if len(positional) != 1:
            raise ValueError("literal message required")
        return native({"target": options["--to"], "message": positional[0]})
    if positional or options.get("--service") not in {"sms", "imessage"}:
        raise ValueError("explicit imsg service required")
    return native({"target": options["--service"] + ":" + options["--to"], "message": options["--text"]})


def _other_code(name, args, context):
    """Tools that run code without a terminal command: Python source, text typed into a running
    program, and a script handed to the scheduler."""
    if name == "execute_code" and isinstance(args.get("code"), str):
        _check(programs.scan_code(args["code"], cwd=context.cwd, trusted=context.trusted, owner=context.owner,
                                  until=context.until), context)
    elif name == "process_manage" and args.get("action") in {"write", "submit"}:
        data = str(args.get("data") or "")
        if executes_send(data) or programs.scan(data, cwd=context.cwd, trusted=context.trusted, owner=context.owner,
                                                files=context.files, until=context.until)[0] == programs.SEND:
            raise Unread(programs.SEND)
    elif name in {"cronjob_manage", "cronjob"} and context.files:
        for key in ("script", "monitor_script"):
            path = args.get(key)
            if isinstance(path, str) and path and programs.scan_file(
                    path, cwd=context.cwd, trusted=context.trusted, owner=context.owner, until=context.until)[0] == programs.SEND:
                raise Unread(programs.SEND)


def classify(tool_name, args, _depth=0, context=None):
    name = tool_name.rsplit(".", 1)[-1] if isinstance(tool_name, str) else ""
    if name in {"execute_code", "process_manage", "cronjob_manage", "cronjob"}:
        if context is not None and isinstance(args, dict):
            _other_code(name, args, context)
        return []
    if name not in {"send_message", "terminal", "tool_call", "parallel"}:
        return []
    try:
        if not isinstance(args, dict) or _depth > 8:
            raise ValueError("invalid call")
        if name == "send_message":
            return native(args)
        if name == "terminal":
            return terminal(args, context)
        field, name_key, args_key = ("calls", "name", "arguments") if name == "tool_call" else ("tool_uses", "recipient_name", "parameters")
        calls = args[field]
        if not isinstance(calls, list) or len(calls) > 128:
            raise ValueError("invalid batch")
        sends = []
        for call in calls:
            if not isinstance(call, dict) or not isinstance(call.get(name_key), str) or not isinstance(call.get(args_key), dict):
                raise ValueError("invalid entry")
            if context is not None and time.monotonic() > context.until:
                raise Unread(programs.SLOW)
            sends.extend(classify(call[name_key], call[args_key], _depth + 1, context))
        return sends
    except Unread:
        raise
    except (ValueError, KeyError, StopIteration, TypeError, UnicodeError) as exc:
        raise Uninspectable("recognized send or batch cannot be inspected") from exc
