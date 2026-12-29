"""Does a terminal command *run* a send, or only *mention* one?

Gatekeeper used to treat any command whose text contained ``imsg send`` or
``hermes send`` as a wrapped send and block it as uninspectable. Most of those
were not sends at all: a ``grep "imsg send"``, a kanban comment quoting a send,
a heredoc that writes a note to a file, ``imsg send --help``.

This module answers one narrower question: is a send word sitting where the
shell would execute it? It is conservative in the direction that matters:

* A send in command position (first word of any simple command, after
  variable assignments and wrapper programs) is an action.
* A string handed to something that executes strings (``bash -c``, ``eval``,
  ``ssh``, ``python -c``, ``osascript -e`` ...) is scanned as an action.
* A heredoc fed to an interpreter (``bash <<EOF``, ``python3 - <<EOF``) is an
  action if its body mentions a send at all; a heredoc fed to ``cat``/``tee``
  (writing a file) is data.
* Command substitution (``$(...)`` and backticks) executes, even inside double
  quotes, and is scanned.
* Anything this scanner cannot tokenize falls back to the old text match, so a
  parse failure never turns a real send into a pass.

Only a False answer changes behaviour (the command is not a send). A True
answer hands the command to the strict classifier unchanged.
"""
from pathlib import PurePosixPath
import re
import shlex

# Phrases that mean "this text talks about a send". Used only on strings that
# will be executed by an interpreter we do not parse (python -c, heredoc to
# python, osascript ...), where any mention is treated as an action.
MENTION = re.compile(
    r"(?<![\w-])(?:imsg|hermes(?:-agent)?|hermes_cli(?:\.main)?)(?:[ \t]+[^\s;&|]+){0,4}?[ \t]+send(?![\w-])"
    r"|(?<![\w-])gws[ \t]+(?:[^\s;&|]+[ \t]+){0,3}?gmail[ \t]+(?:[^\s;&|]+[ \t]+){0,4}?"
    r"(?:send(?![\w-])|\+(?:send|reply|reply-all|forward)(?![\w-]))")
# Looser form for code we do not parse: subprocess.run(["imsg", "send", ...]).
CODE_MENTION = re.compile(
    r"\b(?:imsg|hermes(?:-agent)?|gws)\b[^\n]{0,160}?(?:\bsend\b(?!-)|\+(?:send|reply|reply-all|forward)\b)")
# Code we do not parse (python -c, a heredoc to node ...) counts as a send only if it can
# also start a program: a mention inside a regex, a test table or a print() is data.
EXEC_PRIMITIVE = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|Popen|check_output|check_call|"
    r"pty\.spawn|child_process|execSync|spawnSync|exec\(|system\(|do shell script|Bun\.spawn|Deno\.Command)")

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "mksh", "yash", "xonsh", "rbash"}
# Programs that execute a string argument as shell code.
SHELL_STRING_RUNNERS = {"eval", "ssh", "su", "watch", "script", "tmux", "screen", "parallel", "xargs",
                        "find", "launchctl", "at", "batch", "crontab", "sudo", "doas", "flock",
                        # launchers whose later words or string args are a command line
                        "busybox", "docker", "podman", "limactl", "chroot", "runuser", "pwsh", "expect", "mosh",
                        "dtrace"}
# Programs that execute code we do not parse: any mention inside their args counts.
CODE_RUNNERS = {"python", "python3", "node", "deno", "bun", "perl", "ruby", "osascript", "php", "lua",
                "uv", "uvx", "pipx", "npx", "claude", "codex"}
# Not here on purpose: hermes. Its non-send subcommands take prose (chat -q, kanban
# comment) and a chat it starts runs under its own gated session.
# Wrappers whose following words are the real command.
WRAPPERS = {"env", "nice", "nohup", "time", "command", "exec", "builtin", "caffeinate", "stdbuf",
            "timeout", "gtimeout", "chronic", "unbuffer", "sudo", "doas",
            # launchers that run the words after them
            "arch", "xcrun", "setsid", "taskpolicy", "ionice", "nice", "gnice", "sandbox-exec",
            # more launchers that run the words after their options
            "torify", "torsocks", "unshare", "strace", "dtruss", "lldb", "pkexec", "leaks", "cpulimit",
            "rlwrap", "gtime", "chrt", "faketime", "proxychains", "proxychains4"}
# Wrapper options that take a separate value (the value is not the program). env -S is handled on its own.
_WRAPPER_VALUE_FLAGS = {
    "env": {"-u", "--unset", "-C", "--chdir"}, "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "gtimeout": {"-s", "--signal", "-k", "--kill-after"}, "nice": {"-n", "--adjustment"},
    "gnice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p"}, "taskpolicy": {"-c", "-d", "-g", "-t", "-l", "-p"},
    "xcrun": {"--sdk", "-sdk", "--toolchain", "-toolchain"}, "arch": {"-arch", "--arch"},
    "stdbuf": {"-i", "-o", "-e"}, "sandbox-exec": {"-f", "-p", "-n", "-D"}, "caffeinate": {"-t", "-w"},
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"},
}
# Programs whose literal argv never runs another program (everything else that names a
# send in its argv is treated as a possible send).
_HARMLESS_HEADS = {"grep", "egrep", "fgrep", "rg", "ag", "cat", "head", "tail", "wc", "ls", "echo", "printf",
                   "jq", "sort", "uniq", "diff", "cmp", "file", "stat", "du", "df", "test", "true", "false",
                   "basename", "dirname", "realpath", "readlink", "which", "type", "tr", "cut", "column",
                   "pbcopy", "say", "date", "sleep", "mkdir", "touch", "md5", "shasum", "sha256sum"}
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# A remote/wrapped interpreter reading code from stdin: `ssh h 'python3 -'`, `ssh h node`, `sudo python3 -`.
_REMOTE_CODE = re.compile(r"(?<![\w/.-])(?:python[\d.]*|node|perl|ruby|osascript|php|lua)(?:\s+-[A-Za-z]*)*\s*['\"]?(?=\s*(?:$|\d*[<>|;&]))")
_HEREDOC = re.compile(r"(?<!<)<<(?!<)(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_OPS = set(";&|()<>")
NOT_SENT_FLAGS = {"--dry-run", "--draft", "-h", "--help"}
VALUE_OPTIONS = {"--to", "--cc", "--bcc", "--subject", "--body", "--from", "--message-id", "--format", "-a",
                 "--attach", "--remove", "--sanitize", "--params", "--json", "--upload", "--upload-content-type",
                 "--output", "-o", "--page-limit", "--page-delay"}


def _base(word):
    name = PurePosixPath(word).name
    return re.sub(r"\d+(\.\d+)*$", "", name) if name.startswith("python") else name


def _split_heredocs(command):
    """Return (shell_text_without_bodies, [(owner_line, body), ...])."""
    lines = command.split("\n")
    out, docs, i = [], [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        pending = [(m.group(3), m.group(1) == "-") for m in _HEREDOC.finditer(line)]
        i += 1
        for delim, dash in pending:
            body = []
            while i < len(lines):
                probe = lines[i].lstrip("\t") if dash else lines[i]
                if probe == delim:
                    i += 1
                    break
                closer = re.match(re.escape(delim) + r"(['\"`)].*)$", probe)
                if closer:  # heredoc inside a quoted string: `ssh h 'python3 - <<EOF ... EOF'`
                    out.append(closer.group(1))
                    i += 1
                    break
                body.append(lines[i])
                i += 1
            docs.append((line, "\n".join(body)))
    return "\n".join(out), docs


def _substitutions(text):
    """Contents of $( ... ) (balanced) and `...` anywhere, including inside double quotes."""
    found, i = [], 0
    while True:
        start = text.find("$(", i)
        if start < 0:
            break
        depth, j = 1, start + 2
        while j < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        found.append(text[start + 2:j - 1])
        i = j
    found.extend(re.findall(r"`([^`]*)`", text))
    return found


def _segments(text):
    text = re.sub(r"(?<![\w.])\d+(?=>)", "", text)  # fd numbers: 2>&1, 1>/dev/null
    lex = shlex.shlex(text.replace("\n", " ; "), posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = "#"
    tokens = list(lex)
    segment, segments = [], []
    for token in tokens:
        if token and set(token) <= _OPS:
            if segment:
                segments.append(segment)
            segment = []
            # a redirection target is not a command
            if set(token) <= set("<>"):
                segment = ["__redirect__"]
            continue
        segment.append(token)
    if segment:
        segments.append(segment)
    return [s[1:] if s and s[0] == "__redirect__" else s for s in segments]


_COMPOUND_WORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "function"}


def _strip_prefix(words):
    """Drop assignments and wrapper programs; return the words from the real program on."""
    i = 0
    while i < len(words):
        word = words[i]
        if _ASSIGN.match(word) or word in _COMPOUND_WORDS:
            # `if true; then imsg send ...; fi`, loops, `{ ...; }`, `! cmd`: the command
            # after a compound keyword is still a command
            i += 1
            continue
        if _base(word) in WRAPPERS and _base(word) not in {"sudo", "doas"}:
            i += 1
            while i < len(words) and (words[i].startswith("-") or _ASSIGN.match(words[i])
                                      or re.fullmatch(r"[0-9.]+[smhd]?", words[i])):
                flag, eq, inline = words[i].partition("=")
                if _base(word) == "env" and flag in {"-S", "--split-string"}:
                    # env -S 'imsg send ...': the value is the command line
                    value = inline if eq else (words[i + 1] if i + 1 < len(words) else "")
                    try:
                        split = shlex.split(value)
                    except ValueError:
                        split = value.split()
                    return _strip_prefix(split + words[i + (1 if eq else 2):])
                if not eq and flag in _WRAPPER_VALUE_FLAGS.get(_base(word), ()):
                    i += 1  # skip the option's value too
                i += 1
            continue
        break
    return words[i:]


_SEND_VALUE_OPTIONS = {"--to", "-t", "--text", "--file", "-f", "--chat-id", "-s", "--subject", "--service",
                       "-p", "--profile", "--chat", "--handle", "--attachment"}


def _flag_present(rest, flags):
    """A flag as its own word, not as the value of an option (`--text --help` is a message)."""
    skip = False
    for word in rest:
        if skip:
            skip = False
        elif word in flags:
            return True
        elif word in _SEND_VALUE_OPTIONS:
            skip = True
    return False


def _is_send_words(words):
    if not words:
        return False
    program = _base(words[0])
    rest = words[1:]
    if program != "gws" and _flag_present(rest, {"-h", "--help", "--list", "-l"}):
        return False  # `imsg send --help`, `hermes send --list`: never sends (gws handles its own flags)
    if program == "imsg":
        return rest[:1] == ["send"]
    if program in {"hermes", "hermes-agent", "hermes_cli", "hermes_cli.main"}:
        if "send" in rest[:4]:
            return True
        # any number of global options before it: hermes --a --b x --c send
        before = rest[:rest.index("send")] if "send" in rest else None
        return before is not None and all(
            w.startswith("-") or i and before[i - 1].startswith("-") and "=" not in before[i - 1] for i, w in enumerate(before))
    if program == "gws":
        return gws_send_kind(words) is not None
    if program.startswith("python") and rest[:2] == ["-m", "hermes_cli.main"]:
        return "send" in rest[2:6]
    return False


def gws_send_kind(words):
    """'helper' (+send/+reply/+reply-all/+forward), 'message' (users messages send),
    'draft' (users drafts send), or None. Words start at the gws program."""
    if not words or _base(words[0]) != "gws" or "gmail" not in words[1:]:
        return None
    # global flags (and their values) may sit before the service: gws --format json gmail ...
    g = words.index("gmail")
    if any(not w.startswith("-") and not (words[k].startswith("-") and "=" not in words[k])
           for k, w in enumerate(words[1:g], start=0)):
        return None  # a positional word before gmail: another service (gws drive ... gmail)
    rest = words[g + 1:]
    head, skip = [], False
    for w in rest:
        if skip:
            skip = False
        elif w in NOT_SENT_FLAGS:
            return None  # dry run, draft or help: nothing leaves the mailbox
        elif w in VALUE_OPTIONS:
            skip = True
        elif not w.startswith("-"):
            head.append(w)
    head = head[:3]
    if head[:1] and head[0] in {"+send", "+reply", "+reply-all", "+forward"}:
        return "helper"
    if head == ["users", "messages", "send"]:
        return "message"
    if head == ["users", "drafts", "send"]:
        return "draft"
    return None


# Python we can parse is judged by what it calls, not by the words it holds.
_PY_EXEC_ATTRS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
                  "system", "popen", "spawn", "create_subprocess_exec", "create_subprocess_shell",
                  "posix_spawn", "posix_spawnp"}
_PY_OS_EXEC = re.compile(r"(?:exec|spawn)[lv]p?e?|posix_spawnp?")
_SEND_PROGRAMS = {"imsg", "hermes", "hermes-agent", "gws"}


def _py_strings(node):
    """String constants inside an expression, in source order."""
    import ast
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _py_call_name(func):
    import ast
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


_GIT_BUILTINS = {"status", "log", "diff", "show", "rev-parse", "branch", "add", "commit", "fetch", "pull", "push",
                 "worktree", "stash", "checkout", "switch", "merge", "rebase", "remote", "ls-files", "blame",
                 "tag", "reset", "restore", "clone", "init", "describe", "shortlog", "cat-file", "rev-list"}


def _py_list_may_send(node, code):
    """A literal argv list: a send only if the program is a sender and its subcommand is send-like
    (or not literal, in which case we cannot rule it out)."""
    import ast
    elts = list(node.elts)
    if not elts:
        return False
    head = _py_strings(elts[0])
    program = _base(head[-1]) if head else None
    if program is None and isinstance(elts[0], ast.Attribute) and elts[0].attr == "executable":
        program = "python"  # sys.executable
    literal = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in elts]
    if any(isinstance(e, ast.Starred) for e in elts):
        return bool(CODE_MENTION.search(code))  # [*cmd, ...]: cannot read the argv
    if all(v is not None for v in literal):
        if program in {"imsg", "hermes", "hermes-agent"} and _flag_present(literal[1:], {"-h", "--help", "--list", "-l"}):
            return False  # hermes send --list: a read, as on the command line
        if executes_send(shlex.join(literal), 1):
            return True
        if program in _HARMLESS_HEADS:
            return False
        # shell=True with a one-string list, or an unlisted launcher (awk system(), git
        # alias, vim -c !, open --args ...) carrying send words: cannot rule it out.
        if any(MENTION.search(v) or CODE_MENTION.search(v) for v in literal + [" ".join(literal)]):
            return True
        if program == "git" and len(literal) > 1 and literal[1] in _GIT_BUILTINS:
            return False  # git <builtin> with literal args (an alias can't shadow a builtin)
        if program not in SHELLS | CODE_RUNNERS | WRAPPERS | _SEND_PROGRAMS:
            # an unlisted program (./send.sh, shortcuts run x) in code that names a send: may be it
            return bool(CODE_MENTION.search(code))
    if program is None:
        return bool(CODE_MENTION.search(code))  # unknown program: fall back to the words
    if program in WRAPPERS:
        # ['env'|'nohup'|'timeout', '5', 'imsg', 'send', var]: judge the wrapped program.
        i = 1
        while i < len(literal):
            v = literal[i]
            if v is None:
                return bool(CODE_MENTION.search(code))  # a variable where the program may be
            if _base(v) in WRAPPERS:
                program = _base(v)
                i += 1
                continue
            if v.startswith("-") or _ASSIGN.match(v) or re.fullmatch(r"[0-9.]+[smhd]?", v):
                flag = v.partition("=")[0]
                if program == "env" and flag in {"-S", "--split-string"}:
                    return bool(CODE_MENTION.search(code))  # env -S <command string>
                if "=" not in v and flag in _WRAPPER_VALUE_FLAGS.get(program, ()):
                    i += 1
                i += 1
                continue
            break
        if i >= len(elts):
            return False
        return _py_list_may_send(ast.List(elts=elts[i:], ctx=ast.Load()), code)
    if program in SHELL_STRING_RUNNERS:
        return bool(CODE_MENTION.search(code))  # ssh/xargs/su with a variable: cannot rule it out
    if program in SHELLS or program in CODE_RUNNERS:
        rest = [v for v in literal[1:] if v is not None]
        if program in SHELLS and any(executes_send(v, 1) for v in rest):
            return True
        if program in CODE_RUNNERS and any(code_executes_send(v, {program}) for v in rest):
            return True
        # A script file is not followed (same scope as the README); inline code held in a
        # variable (`python3 -c <var>`, `bash -c <var>`) cannot be ruled out.
        inline = any(v is not None and v.startswith("-") and "c" in v[1:] and not v.startswith("--")
                     for v in literal[1:]) or program in {"osascript", "node", "perl", "ruby"}
        if inline and any(v is None for v in literal[1:]) and bool(CODE_MENTION.search(code)):
            return True
        # a script file run by path (written a line earlier) is not followed; if the code
        # names a send anywhere, it cannot be ruled out.
        runs_file = not inline and any(v is None or not v.startswith("-") for v in literal[1:])
        if not (runs_file and CODE_MENTION.search(code)):
            return False
        return _py_written_may_send(code)
    if program not in _SEND_PROGRAMS:
        if program in _HARMLESS_HEADS:
            return False
        return any(v is None for v in literal[1:]) and bool(CODE_MENTION.search(code)) or any(
            v is not None and (MENTION.search(v) or CODE_MENTION.search(v)) for v in literal)
    if program == "gws":
        words = [v for v in literal[1:] if v is None or not v.startswith("-")]
        if any(v is None for v in words[:4]) and not (None not in words[:1] and words[0] != "gmail"):
            # a variable where the service or the verb goes: cannot rule out a send. One in an
            # option's value (users messages get --params <var>) leaves the verb readable.
            return True
        if None in literal[1:]:
            return gws_send_kind(["gws"] + ["?" if v is None else v for v in literal[1:]]) is not None
        return gws_send_kind(["gws"] + literal[1:]) is not None
    i = 1
    while i < len(literal) and literal[i] is not None and literal[i].startswith("-"):
        i += 2 if literal[i] in {"-p", "--profile"} else 1
    if i >= len(literal):
        return False
    sub = literal[i]
    if sub is None:
        return True  # hermes <variable>: cannot rule out send
    return sub == "send" or (program != "imsg" and "send" in [v for v in literal[i:i + 4] if v])


_SHELL_INDIRECTION = re.compile(r"\$|`|\beval\b|base64|\|\s*(?:ba|z|da|k)?sh\b|\balias\b|\(\)\s*\{")
_PY_WRITE_ATTRS = {"write", "write_text", "write_bytes", "writelines"}


def _py_written_may_send(code):
    """Code that runs a script file: True when it writes a file whose content may send. Written
    constants are judged like any other code (Python by its calls, else as shell); a written value
    the gate cannot read counts as a possible send (without holding test probes)."""
    import ast
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return True
    found = False
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in _PY_WRITE_ATTRS and node.args):
            continue
        found = True
        data = node.args[-1]
        if not (isinstance(data, ast.Constant) and isinstance(data.value, (str, bytes))):
            return True
        text = data.value.decode("utf-8", "replace") if isinstance(data.value, bytes) else data.value
        if CODE_MENTION.search(text) and _SHELL_INDIRECTION.search(text):
            return True  # `i=imsg; $i send`, eval, base64 | sh, alias, f(){...}: hold
        verdict = python_executes_send(text)
        if verdict is None:
            verdict = executes_send(text, 1)
        if verdict:
            return True
    return False if found else False


# Modules whose functions start a process. Their aliases and imported names are tracked.
_PY_EXEC_MODULES = {"subprocess", "os", "pty", "posix", "asyncio", "commands", "popen2"}
# Dynamic lookups that can reach a process start the call walk cannot see. getattr(subprocess, ...)
# and partial(subprocess.run, ...) are caught as escaped references below.
_PY_DYNAMIC = {"__import__", "import_module", "__builtins__", "builtins", "globals", "locals", "vars",
               "modules", "__dict__", "__getattribute__", "__call__", "exec", "eval", "compile",
               "getattr", "attrgetter", "methodcaller"}
# Modules whose imported names are themselves dynamic lookups (from importlib import import_module as im).
_PY_DYNAMIC_MODULES = {"builtins", "operator", "runpy", "ctypes", "pexpect", "sh", "plumbum", "invoke",
                       "fabric", "paramiko"}
# Only these names are dynamic when imported from a module that is otherwise harmless.
_PY_DYNAMIC_NAMES = {"importlib": {"import_module", "__import__", "reload"}, "sys": {"modules"}}


def _py_is_exec_attr(name):
    return name in _PY_EXEC_ATTRS or bool(_PY_OS_EXEC.fullmatch(name))


def _py_aliases(tree):
    """(module aliases, {local name: exec function name}) from every import in the code."""
    import ast
    mods, funcs = {"subprocess", "sp", "os", "pty", "posix"}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                if root in _PY_EXEC_MODULES:
                    mods.add(a.asname or root)
                elif root in _PY_DYNAMIC_MODULES:
                    funcs[a.asname or root] = "__dynamic__"  # importlib.import_module, ctypes.CDLL, pexpect.run
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in _PY_DYNAMIC_MODULES or root in _PY_DYNAMIC_NAMES:
                for a in node.names:
                    if root in _PY_DYNAMIC_MODULES or a.name in _PY_DYNAMIC_NAMES[root] or a.name == "*":
                        funcs[a.asname or a.name] = "__dynamic__"  # any use of these is unresolved
                continue
            if root not in _PY_EXEC_MODULES:
                continue
            for a in node.names:
                if a.name == "*":
                    funcs.update({n: n for n in _PY_EXEC_ATTRS})
                elif _py_is_exec_attr(a.name):
                    funcs[a.asname or a.name] = a.name
                elif a.name in _PY_EXEC_MODULES:
                    mods.add(a.asname or a.name)
    return mods, funcs


def _py_unresolved(tree, mods, funcs):
    """True when a process-starting function is reached in a way the call walk cannot judge:
    held in a variable, passed as an argument (partial/map/Thread), or looked up dynamically."""
    import ast
    call_funcs = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    stored_subscripts = {id(n.value) for n in ast.walk(tree)
                         if isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))}
    attr_values = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and any(k.arg is None for k in node.keywords):
            return True  # f(**kwargs): the command may be in the dict
        if isinstance(node, ast.Name):
            if node.id in _PY_DYNAMIC and not (node.id in {"exec", "eval", "compile"} and id(node) in call_funcs):
                return True  # e = exec; [exec][0](...); getattr(...)
            if funcs.get(node.id) == "__dynamic__":
                return True  # im('subprocess'), run_path(...), CDLL(None).system(...)
            if node.id in funcs and id(node) not in call_funcs:
                return True  # f = run / map(run, ...) / Thread(target=run)
            if node.id in mods and id(node) not in attr_values and not isinstance(node.ctx, ast.Store):
                return True  # the module itself handed somewhere: m = subprocess
        elif isinstance(node, ast.Attribute):
            if node.attr == "modules" and id(node) in stored_subscripts:
                continue  # sys.modules["x"] = None: blocks an import, starts nothing
            if node.attr in _PY_DYNAMIC - {"exec", "eval", "compile", "getattr"}:  # re.compile is not a lookup
                return True
            if (_py_is_exec_attr(node.attr) and isinstance(node.value, ast.Name) and node.value.id in mods
                    and id(node) not in call_funcs):
                return True  # f = subprocess.run; partial(subprocess.run, ...)
    return False


# Names that can start a process. A dynamic lookup only matters when the code can
# reach one of these; getattr/vars/**kw/operator/sys.modules next to a printed send word cannot.
_PY_CAPABLE_NAMES = {
    "subprocess", "pty", "posix", "popen2", "commands", "system", "popen", "Popen", "spawn", "spawnl",
    "spawnlp", "spawnv", "spawnvp", "spawnve", "spawnvpe", "execl", "execlp", "execle", "execlpe", "execv",
    "execvp", "execve", "execvpe", "posix_spawn", "posix_spawnp", "create_subprocess_exec",
    "create_subprocess_shell", "getoutput", "getstatusoutput", "check_output", "check_call",
    "run_path", "run_module", "CDLL", "cdll", "PyDLL", "pydll", "pexpect", "plumbum", "fabric",
    "Connection", "exec_command", "invoke_shell", "sh", "__import__", "import_module", "fork", "forkpty",
    "startfile", "exec", "eval"}
_PY_HARMLESS_IMPORT = re.compile(r"[A-Za-z_][\w.]*")


def _py_capable(tree, code, funcs):
    """True when the code can reach a process start at all: an exec primitive in the text, an
    imported exec function, or a name/attribute/string naming one. import_module or
    __import__ of a constant, non-exec module (json) is not a capability."""
    import ast
    if EXEC_PRIMITIVE.search(code):
        return True
    if any(v != "__dynamic__" for v in funcs.values()):
        return True
    benign = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and _py_call_name(node.func) in {"import_module", "__import__"}:
            a = node.args[0]
            if (isinstance(a, ast.Constant) and isinstance(a.value, str) and _PY_HARMLESS_IMPORT.fullmatch(a.value)
                    and a.value.split(".")[0] not in _PY_EXEC_MODULES | _PY_DYNAMIC_MODULES | {"importlib"}):
                benign.add(id(node.func))
                if isinstance(node.func, ast.Attribute):
                    benign.add(id(node.func.value))
    for node in ast.walk(tree):
        if id(node) in benign:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in _PY_CAPABLE_NAMES:
            if node.id in {"exec", "eval"}:
                continue  # these two are judged by their argument in the call walk
            return True
        if isinstance(node, ast.Attribute) and node.attr in _PY_CAPABLE_NAMES:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            parts = set(re.split(r"[^\w]+", node.value)) if len(node.value) < 200 else set()
            if parts & (_PY_CAPABLE_NAMES | {"os"}) and node.value.strip() in (
                    _PY_CAPABLE_NAMES | {"os"}) | {f"{m}.{a}" for m in ("os", "subprocess") for a in _PY_EXEC_ATTRS}:
                return True  # getattr(m, 'system'), sys.modules['subprocess'], methodcaller('system')
    return False


def python_executes_send(code):
    """True when parsed Python may start a send; None when the code does not parse."""
    import ast
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return None
    mention = bool(CODE_MENTION.search(code))
    mods, funcs = _py_aliases(tree)
    if mention and _py_capable(tree, code, funcs) and _py_unresolved(tree, mods, funcs):
        return True
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _py_call_name(node.func)
        if isinstance(node.func, ast.Name) and name in funcs:
            name = funcs[name]  # from subprocess import run as r; r([...])
        if name in {"exec", "eval"} and isinstance(node.func, ast.Name):  # compile() alone runs nothing
            arg = node.args[0] if node.args else None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if python_executes_send(arg.value):
                    return True
            elif arg is not None and mention:
                return True
            continue
        os_exec = bool(_PY_OS_EXEC.fullmatch(name))
        if not (name in _PY_EXEC_ATTRS or os_exec):
            continue  # spec.loader.exec_module(...), print(...), re.search(...): not a process start
        if name == "run" and isinstance(node.func, ast.Attribute) and not (
                isinstance(node.func.value, ast.Name) and node.func.value.id in mods):
            continue  # asyncio.run(...), app.run(...): not a process start
        if name == "run" and isinstance(node.func, ast.Attribute) and node.func.value.id == "asyncio":
            continue
        args = list(node.args) + [k.value for k in node.keywords if k.arg in {"args", "cmd", "command"}]
        if name in {"create_subprocess_exec", "spawn"} and len(node.args) > 1 and not os_exec:
            # asyncio.create_subprocess_exec('imsg', 'send', ...): the positional args are the argv
            args = [ast.List(elts=list(node.args), ctx=ast.Load())]
        if os_exec:
            # os.execvp(file, argv): judge the argv list (second argument) with the program name
            argv = next((a for a in args if isinstance(a, (ast.List, ast.Tuple))), None)
            if argv is not None and _py_list_may_send(argv, code):
                return True
            if argv is None and mention:
                return True
            continue
        if not args:
            continue
        arg = args[0]
        if isinstance(arg, (ast.List, ast.Tuple)):
            if _py_list_may_send(arg, code):
                return True
        elif isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            if executes_send(arg.value, 1):
                return True
        elif isinstance(arg, ast.JoinedStr):
            text = "".join(v.value if isinstance(v, ast.Constant) else "X" for v in arg.values)
            if executes_send(text, 1) or (not isinstance(arg.values[0], ast.Constant) and mention):
                return True
        elif mention:
            return True  # a command held in a variable: cannot rule out a send
    return False


def code_executes_send(code, runners=()):
    """Code run by an interpreter: parsed Python by its calls, anything else by mention + exec primitive."""
    if not runners or "python" in runners or any(str(r).startswith("python") for r in runners):
        verdict = python_executes_send(code)
        if verdict is not None:
            return verdict
    return bool(CODE_MENTION.search(code) and EXEC_PRIMITIVE.search(code))


def _raw_python_c(text):
    """The code strings passed to `python -c` in a shell command, newlines intact ([] if unsure)."""
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace_split = True
        lex.commenters = ""
        words = list(lex)
    except ValueError:
        return []
    def program(word):
        var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", word)
        value = _assigned(text, var.group(1)) if var else word  # P=.../python; $P -c "..."
        return _base(value.split()[0]) if value and value.split() else ""
    return [words[i + 1] for i, w in enumerate(words[:-1])
            if w == "-c" and i > 0 and program(words[i - 1]) == "python"]


def _assigned(text, name):
    """The last literal value assigned to shell variable `name` in `text`, or None."""
    found = None
    for m in re.finditer(r"(?:^|[\s;&|(])" + re.escape(name) + r"=('[^']*'|\"[^\"$`]*\"|[^\s;&|$`'\"]*)", text):
        found = m.group(1).strip("'\"")
    return found


def executes_send(command, _depth=0):
    """True when a send may run; False only when every send word is plainly data."""
    if _depth > 6:
        return True
    flat = command.replace("\\\n", "").replace("\\", "").replace("'", "").replace('"', "")
    if not (MENTION.search(flat) or CODE_MENTION.search(command)):
        return False
    text = command.replace("\\\n", "")
    shell_text, docs = _split_heredocs(text)
    for owner, body in docs:
        owner_words = _owner_program(owner)
        if owner_words & SHELLS:
            if executes_send(body, _depth + 1):
                return True
        elif owner_words & SHELL_STRING_RUNNERS:
            # `ssh host 'python3 -' <<EOF`: the body is code run remotely; use the code rule
            remote = _REMOTE_CODE.search(_HEREDOC.sub(" ", owner))
            if remote:
                if code_executes_send(body, {_base(remote.group(0).split()[0].strip("'\""))}):
                    return True
            elif MENTION.search(body):
                return True
        elif owner_words & CODE_RUNNERS:
            if code_executes_send(body, owner_words & CODE_RUNNERS):
                return True
        # cat/tee/grep/... : the body is data
    for inner in _substitutions(shell_text):
        if executes_send(inner, _depth + 1):
            return True
    try:
        segments = _segments(shell_text)
    except ValueError:
        return True  # cannot tokenize: keep the old text-match behaviour
    for raw in segments:
        words = _strip_prefix(raw)
        if not words:
            continue
        if _is_send_words(words):
            return True
        if words[0] in {"$", "alias"}:
            return True  # `$(echo imsg) send ...`, alias s='imsg send' (a send is mentioned)
        if words[0].startswith("$"):
            # a variable in the program position. Resolve it from an assignment in the same
            # command; unresolved, hold only when the rest reads like a send (`$i send ...`).
            var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(.*)", words[0])
            value = _assigned(shell_text, var.group(1)) if var else None
            if value is None:
                if words[1:2] == ["send"] or MENTION.search(" ".join(["imsg"] + words[1:])) and "send" in words[1:5]:
                    return True
                continue
            try:
                head = shlex.split(value + (var.group(2) if var else ""))
            except ValueError:
                return True
            words = head + words[1:]
            if not words:
                continue
            if _is_send_words(_strip_prefix(words)):
                return True
            if _base(words[0]) not in SHELLS | CODE_RUNNERS | SHELL_STRING_RUNNERS and MENTION.search(" ".join(words)):
                return True  # shells and code runners are judged by their code below, not by a mention
        program = _base(words[0])
        args = words[1:]
        if program in SHELLS and not any(not a.startswith("-") for a in args) and not any(
                a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]) for a in args):
            return True  # a bare shell at the end of a pipe reads the send from stdin
        if program in SHELLS:
            if "-c" in args or any(a.startswith("-") and "c" in a[1:] and not a.startswith("--") for a in args):
                if any(executes_send(a, _depth + 1) for a in args if not a.startswith("-")):
                    return True
            elif args and not args[0].startswith("-") and MENTION.search(" ".join(args)):
                return True
        elif program in SHELL_STRING_RUNNERS:
            if any(_is_send_words(args[k:]) for k in range(len(args))):
                return True
            if any(executes_send(a, _depth + 1) for a in args if " " in a or "\n" in a):
                return True
        elif program in CODE_RUNNERS:
            if program == "python" and "-c" in args:
                # _segments() flattens newlines; read the -c code from the raw command instead.
                code = _raw_python_c(shell_text) or args[args.index("-c") + 1:args.index("-c") + 2]
                if any(code_executes_send(a, {"python"}) for a in code):
                    return True
            elif any(code_executes_send(a, {program}) for a in args):
                return True
    return False


def _owner_program(line):
    """Base names of the program that reads the heredoc, plus anything it is piped into.

    Only the simple command holding ``<<`` (and what follows it) counts: in
    ``f=$(grep .. | xargs ls); python3 - "$f" <<EOF`` the body goes to python3, not xargs.
    """
    m = _HEREDOC.search(line)
    head, tail = (line[:m.start()], line[m.end():]) if m else (line, "")
    head = head[_open_quote_end(head):]  # inside `ssh h 'cmd <<EOF`: the owner is cmd
    try:
        segments = _segments(head)
        tail_segments = _segments(_HEREDOC.sub(" ", tail))
    except ValueError:
        return SHELLS  # unknown owner: scan the body as shell
    names = set()
    for raw in segments[-1:] + tail_segments:
        words = _strip_prefix(raw)
        if words:
            names.add(_base(words[0]))
    return names


def _open_quote_end(text):
    """Index just past a quote still open at the end of text (0 when all quotes close)."""
    quote, start, i = None, 0, 0
    while i < len(text):
        c = text[i]
        if quote is None:
            if c == "\\":
                i += 1
            elif c in "'\"":
                quote, start = c, i + 1
        elif c == quote:
            quote = None
        elif c == "\\" and quote == '"':
            i += 1
        i += 1
    return start if quote else 0
