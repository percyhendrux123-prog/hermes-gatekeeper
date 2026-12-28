"""Which program text does a command hand to an interpreter, and may that text send?

``shellscan`` finds sends that are written out. This module covers what it leaves open: text a shell
gets from a variable, stdin or an encoding, script files on disk, and programs whose options run
another program. It resolves what it can (assignments, heredocs, literal pipes, base64, files written
earlier in the same command, script files read once and pinned by hash). What it can't resolve and
would run as code is held. It runs nothing and opens files read-only.

Not covered here: what an installed program does by itself, and a file on another machine. Those need
the send door (``send_door/``), where the agent's user has no login to send with.
"""
import ast
import fnmatch
import glob
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import stat
import sys
import time

from .shellscan import CODE_MENTION, EXEC_PRIMITIVE, MENTION, _is_send_words, _py_aliases, code_executes_send, python_executes_send
from .shellwords import UNKNOWN as U, Unparsed, ansi_c, lex
from .writes import Changed, Writes

SEND = "it runs a send inside other program text"
TEXT = "it runs program text the gate cannot read (from a variable, stdin, an encoding or a download)"
MISSING = ("it runs a script the gate cannot find or read; use an absolute path to an existing file. If this command makes the "
           "script, run that step first, on its own")
NUL = "it runs a file with zero bytes in it that is not a program; the gate cannot tell what a shell would make of it"
CHANGED = "a step in this command can change a script it runs; run that step first, on its own, then run the script"
SLOW = "it takes too long to read everything it runs"
GROWS = "it builds more text than the gate will follow"
MANY = "it uses more files than the gate reads"
UNLISTED = ("a script on trusted_scripts uses a file that is not on it, or that was changed; python3 -m gatekeeper.hashes <script> "
            "lists every file it needs")
# These hold wherever they come up. Others are dropped in code that only might run.
FIRM = {SEND, NUL, CHANGED, SLOW, GROWS, MANY, UNLISTED}
LARGE = "it runs a script that is too large to check"
LINK = "it runs a script through a link that leaves its folder"
DEEP = "it runs scripts that call scripts too many levels deep"
OTHER = "it hands a command to a program that runs other programs, and the gate cannot tell which"

MAX_SCRIPT = 512 * 1024
MAX_LEVELS = 4
MAX_FILES = 400
MAX_BYTES = 16 * 1024 * 1024
MAX_MODULES = 300
MAX_VALUE = 64 * 1024           # one variable, array or argument list; longer is unreadable
MAX_TEXT = 8 * 1024 * 1024      # everything one command expands to
MAX_WORD = 1024 * 1024          # one word with values in it
MAX_TRIM = 4096                 # ${a%pattern} is worked out up to here
SECONDS = 8.0                   # for one tool call; the host drops a hook after 30
MAX_STEPS = 20_000
MAX_CHOICES = 20

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "rbash", "yash", "csh", "tcsh", "fish"}
CODE = {"python": "python", "pypy": "python", "node": "node", "nodejs": "node", "deno": "node", "bun": "node", "tsx": "node",
        "ts-node": "node", "ruby": "ruby", "perl": "perl", "php": "php", "lua": "lua", "luajit": "lua", "tclsh": "tcl",
        "Rscript": "r", "osascript": "osascript", "expect": "tcl", "swift": "swift", "groovy": "groovy"}
INLINE = {"python": {"-c"}, "node": {"-e", "-p", "--eval", "--print", "-pe"}, "ruby": {"-e"}, "perl": {"-e", "-E"},
          "php": {"-r"}, "lua": {"-e"}, "osascript": {"-e"}, "tcl": {"-c"}, "r": {"-e"}, "swift": {"-e"}, "groovy": {"-e"}}
CODE_VALUES = {"python": {"-W", "-X", "--check-hash-based-pycs"}, "node": {"-r", "--require", "--import", "--loader", "-C"},
               "osascript": {"-l", "-s"}, "ruby": {"-I", "-r"}, "perl": {"-I"}}
EXTENSIONS = {".go": "go", ".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".rb": "ruby", ".pl": "perl",
              ".php": "php", ".lua": "lua", ".applescript": "osascript", ".tcl": "tcl", ".exp": "tcl"}
SENDERS = {"imsg", "hermes", "hermes-agent", "gws"}
SENDER_VALUES = {"-p", "--profile", "--format", "--db"}

# Launchers that run the words after them: options that take a value, and how many plain words come first.
LAUNCHERS = {
    "nohup": ((), 0), "time": (("-o", "-f"), 0), "gtime": (("-o", "-f"), 0), "builtin": ((), 0), "coproc": ((), 0),
    "nice": (("-n", "--adjustment"), 0), "gnice": (("-n", "--adjustment"), 0), "setsid": ((), 0), "chronic": ((), 0),
    "caffeinate": (("-t", "-w"), 0), "stdbuf": (("-i", "-o", "-e"), 0), "gstdbuf": (("-i", "-o", "-e"), 0),
    "timeout": (("-s", "--signal", "-k", "--kill-after"), 1), "gtimeout": (("-s", "--signal", "-k", "--kill-after"), 1),
    "unbuffer": ((), 0), "arch": (("-arch", "--arch", "-e", "-d"), 0), "xcrun": (("--sdk", "-sdk", "--toolchain"), 0),
    "taskpolicy": (("-c", "-d", "-g", "-t", "-l", "-p"), 0), "ionice": (("-c", "-n"), 0), "exec": (("-a",), 0),
    "sandbox-exec": (("-f", "-p", "-n", "-D"), 0), "faketime": (("-f",), 1), "chrt": ((), 1), "taskset": ((), 1),
    "cpulimit": (("-l", "--limit"), 0), "torify": ((), 0), "torsocks": ((), 0), "proxychains": (("-f",), 0),
    "proxychains4": (("-f",), 0), "rlwrap": (("-f", "-H", "-P"), 0), "strace": (("-o", "-e", "-s", "-p"), 0),
    "ltrace": (("-o", "-e"), 0), "dtruss": (("-n", "-p"), 0), "leaks": ((), 0), "unshare": ((), 0), "xvfb-run": (("-n", "-s"), 0),
    "sudo": (("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"), 0), "doas": (("-u", "-C"), 0), "pkexec": (("--user",), 0),
    "chroot": ((), 1), "runuser": (("-u", "-g"), 0), "systemd-run": (("-u", "-p", "--unit"), 0), "dbus-run-session": ((), 0),
    "busybox": ((), 0), "poetry": ((), 0), "pipenv": ((), 0), "command": ((), 0),
    "setarch": ((), 1), "numactl": (("-N", "-m", "-C"), 0), "firejail": ((), 0), "prlimit": ((), 0), "setpriv": (
        ("--reuid", "--regid"), 0), "gosu": ((), 1), "su-exec": ((), 1), "entr": ((), 0),
}
RUN_WORD = {"poetry": "run", "pipenv": "run", "uv": "run", "pdm": "run", "hatch": "run", "op": "run", "doppler": "run",
            "dotenvx": "run", "bundle": "exec", "mise": "exec", "rbenv": "exec", "pyenv": "exec", "conda": "run", "rye": "run"}
RUN_VALUES = {"--with", "--python", "-p", "--project", "--directory", "--extra", "--group", "--env-file", "-n", "--with-editable",
              "--with-requirements", "--index-url", "--index", "--package", "--color", "--cache-dir", "--refresh-package", "-f", "-e"}
# Environment variables whose value a program later runs.
RUN_ENV = {"PAGER", "MANPAGER", "GIT_PAGER", "GH_PAGER", "SYSTEMD_PAGER", "EDITOR", "VISUAL", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR",
           "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS", "BROWSER",
           "PROMPT_COMMAND", "RSYNC_RSH", "CVS_RSH", "GIT_PROXY_COMMAND"}
RUN_FILE_ENV = {"BASH_ENV", "ENV", "PYTHONSTARTUP"}
LOAD_ENV = {"LD_PRELOAD", "DYLD_INSERT_LIBRARIES"}
GIT_RUN_KEY = re.compile(
    r"(?:alias|pager|interactive)\..+|core\.(?:pager|editor|sshcommand|fsmonitor|askpass|gitproxy|hookspath)|sequence\.editor|"
    r"diff\.external|(?:.+\.)?(?:cmd|command|textconv|helper|clean|smudge|process|driver|program|difffilter)", re.I)
GIT_VALUES = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
SAFE_ENV = {"HOME", "USER", "LOGNAME", "TMPDIR", "SHELL"}
# A call that starts a program, with its first argument written out: system("..."), execSync('...').
RUNS_SHELL = re.compile(r"""\b(?:system|exec|execSync|execFile\w*|spawn\w*|popen\w*|shell_exec|passthru|proc_open)\s*\(?\s*(["'`])((?:(?!\1)[^\\\n]|\\.){2,2000})\1""")
# The same in languages the shared list of process calls doesn't name.
OTHER_EXEC = re.compile(r"\bos/exec\b|\bProcess\s*\(|\bNSTask\b|\bposix_spawn|\bos\.execute\b|\bio\.popen\b|\bshell_exec\b|\bpassthru\b|\bproc_open\b|"
                        r"\bpopen\d?\b|\.execute\s*\(|\bsystem2?\s*\(?|\bIO\.popen\b|\bOpen3\b|`")
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac", "time"}
EVAL_TOOLS = re.compile(r"(?:\S*/)?(?:brew shellenv|ssh-agent(?: -[sc])?|dircolors(?: -b)?|direnv (?:hook|export) \w+|"
                        r"(?:pyenv|rbenv|nodenv|jenv) init[\w -]*|fnm env[\w -]*|conda shell\.\w+ hook|"
                        r"(?:starship|zoxide|mise|atuin) (?:init|activate) \w+|locale)")
FILTERS = {"sed", "gsed", "grep", "egrep", "tr", "cut", "head", "tail", "awk", "sort", "uniq"}
QUIET = {"cd", "pushd", "popd", "export", "unset", "set", "shopt", "true", "false", "test", "[", "[[", "mkdir", "rm", "touch",
         "chmod", "local", "declare", "typeset", "readonly", "sleep", ":", "wait", "trap", "source", "."}
SYSTEM = ("/usr/", "/bin/", "/sbin/", "/opt/", "/System/", "/Library/", "/Applications/", "/nix/")
_TEMP = "/\ue001mktemp/"
# Settings that give an interpreter other code to load.
CODE_ENV = {"PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "NODE_PATH", "RUBYLIB", "RUBYOPT", "PERL5LIB", "PERL5OPT"}


class Hold(Exception):
    """The command runs program text that sends, or that the gate cannot read."""
    trail = ()  # program names on the way in; for measuring only, never shown


class Copy:
    """A file made earlier in the same command from another file."""
    def __init__(self, path):
        self.path = path


class Edited:
    """A script changed earlier in the same command: its text before, and the literal words of the edit."""
    def __init__(self, text, edit):
        self.text, self.edit = text, edit


class Choice(list):
    """The values a loop variable takes."""


def program(data):
    """Is this the start of a compiled program? A few magic letters are not enough: a shell runs what the system won't."""
    if data[:4] == b"\x7fELF" and len(data) >= 52:
        order = {1: "little", 2: "big"}.get(data[5])
        return bool(order) and data[4] in (1, 2) and data[6] == 1 and int.from_bytes(data[16:18], order) in (2, 3)
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") and len(data) >= 28:
        return int.from_bytes(data[12:16], "little") == 2 and int.from_bytes(data[16:20], "little") > 0
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return 0 < int.from_bytes(data[4:8], "big") < 20  # a Java class has its version there, 45 or more
    return False


def first(path, size):
    """The first bytes of a regular file, b"" for anything else. Never waits for a pipe."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        return os.read(fd, size) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
    finally:
        os.close(fd)


class Shared:
    def __init__(self, trusted, path, until=None):
        self.until = until or time.monotonic() + SECONDS
        self.expanded = 0
        self.ran, self.loops, self.background, self.loose = {}, 0, False, set()
        self.reading = []  # program code being read: (text, the words it was given, is it written in the command)
        self.own = set()  # files a trusted script made itself
        self.venvs, self.vouched, self.listing, self.code_env = set(), set(), None, False
        self.read_scripts = True
        self.owner = None  # says whether a send goes only to the owner's own channel
        self.files, self.pins, self.notes = {}, {}, []
        self.trusted, self.path = dict(trusted or {}), path
        self.steps = self.reads = self.read_bytes = self.temps = 0
        self.edits, self.modules = [], set()
        self.rewritten = []  # folders where this command may have changed files the gate can't name
        self.stack = []


def base(word):
    name = word.rsplit("/", 1)[-1]
    return re.sub(r"[\d.]+$", "", name) if re.match(r"(?:python|pypy|ruby|perl|php|lua|tclsh)[\d.]+$", name) else name


class Scan(Writes):
    vouch = False  # reading a script on trusted_scripts: only for the files it uses

    def __init__(self, cwd="", *, shared=None, variables=None, positional=None, trusted=None, path=None, remote=False, level=0, until=None):
        self.cwd = cwd or None
        self.shared = shared or Shared(trusted, path or os.environ.get("PATH", os.defpath), until)
        self.vars = dict(variables or {})
        self.positional = positional  # None: unknown; else [name, arg1, ...]
        self.remote, self.level = remote, level
        self.functions, self.calling = {}, ()
        self.names, self.constants = (set(), {}), {}  # of the Python code being read
        self.name_only = False  # the program word was one quoted value
        self.edited = None  # set when the last command printed an edited copy of known text
        self.here = ""  # the Python file being read

    def child(self, **over):
        kw = {"shared": self.shared, "variables": self.vars, "positional": self.positional, "remote": self.remote,
              "level": self.level}
        kw.update(over)
        new = Scan(kw.pop("cwd", self.cwd or ""), **kw)
        new.functions, new.calling, new.vouch = dict(self.functions), self.calling, self.vouch
        return new

    @staticmethod
    def changed():
        return Hold(CHANGED)

    def tick(self):
        if time.monotonic() > self.shared.until:
            raise Hold(SLOW)

    def spend(self, size):
        """Everything a command expands to counts, so a few characters can't become gigabytes."""
        self.shared.expanded += size
        if self.shared.expanded > MAX_TEXT:
            raise Hold(GROWS)

    @staticmethod
    def kept(value):
        """A variable's value; one that is too long is unknown."""
        size = len(value) if isinstance(value, str) else sum(len(v) + 1 for v in value)
        return value if size <= MAX_VALUE else U

    # ---- values ----------------------------------------------------------------------------

    def value(self, expr):
        """A parameter's value: str, tuple (several words) or U."""
        if expr in {"@", "*"}:
            return U if self.positional is None else tuple(self.positional[1:])
        if expr.isdigit():
            if self.positional is None:
                return U
            return self.positional[int(expr)] if int(expr) < len(self.positional) else ""
        if expr in {"?", "$", "!", "#", "-"} or expr.startswith("#"):
            return "0"
        m = re.match(r"([A-Za-z_]\w*|[0-9@*])(.*)$", expr, re.S)
        if not m:
            return U
        name, rest = m.groups()
        if not rest:
            if name in self.vars:
                found = self.vars[name]
                return found[0] if isinstance(found, (tuple, Choice)) and found else found if isinstance(found, str) else ""
            if name == "PWD":
                return self.cwd or U
            if name in {"BASH_SOURCE", "0"}:
                return self.positional[0] if self.positional else U
            if (name in SAFE_ENV or name.startswith("HERMES_KANBAN_")) and not self.remote:
                return os.environ.get(name) or U
            return U
        if rest in {"[@]", "[*]"}:
            found = self.vars.get(name)
            return found if isinstance(found, tuple) else U if found is None else self.value(name)
        if rest == "[0]":
            return self.value(name)
        known = self.value(name)
        if isinstance(known, tuple) or U in known:
            if "$(" in rest or "`" in rest:
                self.text(self._parts(rest))
            return U
        if rest[0] in ":-=+?":
            op = rest[1:2] if rest[0] == ":" else rest[0]
            other = self.text(self._parts(rest[2:] if rest[0] == ":" else rest[1:]))
            if op in {"-", "="}:
                return known or other
            if op == "+":
                return other if known else ""
            return known if op == "?" else U
        if rest[0] in "%#":
            if len(known) > MAX_TRIM:
                return U
            pat = rest.lstrip(rest[0])
            pat = self.text(self._parts(pat))
            cuts = range(len(known) + 1)
            if rest[0] == "%":
                hits = [i for i in cuts if fnmatch.fnmatchcase(known[i:], pat)]
                return known[:(hits[0] if rest[:2] == "%%" else hits[-1])] if hits else known
            hits = [i for i in cuts if fnmatch.fnmatchcase(known[:i], pat)]
            return known[(hits[-1] if rest[:2] == "##" else hits[0]):] if hits else known
        return U

    @staticmethod
    def _parts(text):
        from .shellwords import dq_parts
        return dq_parts(text)

    def fields(self, parts, split=True):
        """The words one written word becomes."""
        out, cur = [], None
        whole = parts[0][1] if len(parts) == 1 and parts[0][0] == "lit" and not parts[0][2] else ""
        if split and re.fullmatch(r"\{[^{}]*,[^{}]*\}", whole):
            return whole[1:-1].split(",")
        for kind, text, quoted in parts:
            if kind == "lit":
                if cur is None and not out and not quoted and (text == "~" or text.startswith("~/")):
                    text = (U if self.remote else os.path.expanduser("~")) + text[1:]
                cur = (cur or "") + text
                continue
            if kind == "array":
                cur = (cur or "") + U
                continue
            if kind == "feed":
                self.child().run(text, U)
                cur = (cur or "") + U
                continue
            if kind == "proc":
                self.captured(text)
                cur = (cur or "") + U
                continue
            got = self.value(text) if kind == "var" else self.captured(text)
            size = len(got) if isinstance(got, str) else sum(len(v) + 1 for v in got)
            self.spend(size)
            if size + len(cur or "") > MAX_WORD:
                raise Hold(GROWS)
            if isinstance(got, tuple):
                if quoted and text not in {"*"} and "[*]" not in text:
                    for n, item in enumerate(got):
                        if n:
                            out.append(cur)
                            cur = None
                        cur = (cur or "") + item
                    continue
                got = " ".join(got)
            if quoted or not split:
                cur = (cur or "") + got
                continue
            ifs = self.vars.get("IFS")
            pieces = re.split("[" + re.escape(ifs) + "]+" if isinstance(ifs, str) and ifs and U not in ifs else r"[ \t\n]+", got)
            for n, piece in enumerate(pieces):
                if n and cur is not None:
                    out.append(cur)
                    cur = None
                if piece:
                    cur = (cur or "") + piece
        if cur is not None:
            out.append(cur)
        return out

    def text(self, parts):
        return " ".join(self.fields(parts, split=False))

    def captured(self, text):
        """Judge a substitution and return what it prints, or U."""
        out = self.child().run(text)
        return U if U in out else out.rstrip("\n")

    # ---- shell text ------------------------------------------------------------------------

    def shell(self, text, stdin=None, positional=None, **over):
        """Program text for a shell. Unknown parts could be any code, so they hold."""
        text = self.plain(text)
        if U in text and (not self.level or MENTION.search(text)):
            raise Hold(SEND if MENTION.search(text) else TEXT)
        return self.child(positional=positional if positional is not None else [""], **over).run(text, stdin)

    def plain(self, text):
        """Program text that may be an edited copy: judge the words of the edit, then the text before it."""
        if not isinstance(text, Edited):
            return text
        self.edit_words(text.edit)
        raise Hold(CHANGED)  # words that were harmless before an edit can be a send after it

    @staticmethod
    def edit_words(edit):
        if re.search(r"\b(?:imsg|gws)\b|\bhermes\b[^\n]{0,80}\bsend\b", edit):
            raise Hold(SEND)

    def run(self, text, stdin=None):
        """Judge every command in ``text``; return what it prints (with U where unknown)."""
        self.tick()
        if "\0" in text:
            raise Hold(NUL)  # a shell drops them, so the words it runs are not the words here
        try:
            tokens = lex(text)
        except (Unparsed, RecursionError):
            if MENTION.search(text) or len(text) > 200_000:
                raise Hold(SEND) from None
            return U  # an open quote or bracket: the shell refuses it too
        return self.tokens(tokens, stdin)

    def define(self, tokens, i):
        """``name() { ... }`` at token i: keep the body for its calls; return the index after it."""
        def bare(k):
            return self._bare(tokens[k][1]) if k < len(tokens) and tokens[k][0] == "word" else ""
        name, j = bare(i), i + 1
        if name == "function":
            name, j = bare(i + 1), i + 2
        if tokens[j:j + 1] == [("op", "(")]:
            if tokens[j + 1:j + 2] != [("op", ")")]:
                return None
            j += 2
        elif bare(i) != "function":
            return None
        while tokens[j:j + 1] == [("op", "\n")]:
            j += 1
        if not name or bare(j) != "{":
            return None
        depth, k = 0, j
        while k < len(tokens):
            depth += {"{": 1, "}": -1}.get(bare(k), 0)
            k += 1
            if not depth:
                self.functions[name] = tokens[j + 1:k - 1]
                return k
        return None

    def tokens(self, tokens, stdin):
        printed, words, redirs = [], [], []
        source, chosen = stdin, False  # stdin of the current command; an earlier side of || already printed
        groups, grouped = [], None  # where each open ( or { began to print; what the one just closed printed
        end, at = tokens + [("op", "\n")], 0
        while at < len(end):
            token = end[at]
            if token[0] == "word" and not words:
                after = self.define(end, at)
                if after:
                    at = after
                    continue
            at += 1
            if token[0] == "word":
                words.append(token[1])
                continue
            if token[0] == "redir":
                redirs.append(token[1:])
                continue
            op = token[1]
            bare = self._bare(words[0]) if words else ""
            if op == "(" and not words:
                groups.append(len(printed))
                continue
            for _ in range(len(words)):
                if self._bare(words[0]) != "{":
                    break
                groups.append(len(printed))
                words.pop(0)
            if op == "&":
                self.shared.background = True
            if words and bare in {"done", "fi", "esac"} and op in {"|", "|&"}:
                self.shared.loops -= bare == "done" and self.shared.loops > 0
                grouped = U
            if words and bare == "}" or op == ")":
                if op == ")" and words and bare != "}":
                    printed.append(self.simple(words, redirs, source))
                    words, redirs = [], []
                start = groups.pop() if groups else 0
                grouped = "".join(printed[start:])
                if op == ")":
                    source = stdin
                    continue
            if grouped is not None and op in {"|", "|&"} and (not words or bare in {"}", "done", "fi", "esac"}):
                if redirs or len(words) > 1:
                    self.simple(words, redirs, source)
                out, grouped, words, redirs = grouped, None, [], []
            elif words or redirs:
                grouped = None
                out = self.simple(words, redirs, source)
                words, redirs = [], []
            elif op == "\n":
                continue
            else:
                out = ""
            if op in {"|", "|&"}:
                source, self.edited = self.edited if self.edited and U in out else out, None
            else:
                if not chosen:
                    printed.append(out)
                chosen = op == "||" and bool(out) and U not in out or chosen and op in {"||", "&&"}
                source = stdin
        return "".join(printed)

    def simple(self, words, redirs, stdin):
        """One simple command, once per value of a loop variable it uses."""
        if not self.vouch:
            return self.each(words, redirs, stdin)
        try:
            return self.each(words, redirs, stdin)
        except Hold as hold:  # what a trusted script does itself is the owner's word; the files it uses are not
            if str(hold) in FIRM - {SEND}:
                raise
            return U

    def each(self, words, redirs, stdin):
        self.tick()
        self.shared.steps += 1
        if self.shared.steps > MAX_STEPS:
            raise Hold(GROWS)
        loops = {n for parts in words + [r[1] for r in redirs] for k, t, _ in parts if k in {"var", "sub", "proc"}
                 for n in re.findall(r"[A-Za-z_]\w*", t) if isinstance(self.vars.get(n), Choice)}
        if not loops:
            return self.once(words, redirs, stdin)
        keep, out = dict(self.vars), ""
        for i in range(max(len(keep[n]) for n in loops)):
            for n in loops:
                self.vars[n] = keep[n][min(i, len(keep[n]) - 1)]
            out += self.once(words, redirs, stdin)
            self.spend(len(out))
        for n in loops:
            self.vars[n] = keep[n]
        return out

    def once(self, words, redirs, stdin):
        fed = stdin
        writes = []
        for op, parts in redirs:
            if op == "<<":
                fed = self.text(parts)
            elif op == "<<<":
                fed = self.text(parts) + "\n"
            elif op in {"<", "<>"}:
                fed = self.contents(self.text(parts)) if parts and parts[0][0] != "proc" else self.proc(parts)
            elif op in {">", ">>", ">|"}:
                writes.append((op, self.text(parts)))
            elif parts and op == "2>":
                self.text(parts)
        words = list(words)
        while words and self._bare(words[0]) in KEYWORDS:
            word = self._bare(words.pop(0))
            timed = word == "time"
            if word in {"while", "until"}:
                self.shared.loops += 1
            elif word == "done":
                self.shared.loops -= self.shared.loops > 0
            while timed and words and self._bare(words[0]) in {"-p", "--"}:
                words.pop(0)
        head = self._bare(words[0]) if words else ""
        if head in {"for", "select"}:
            return self.loop(words)
        if head == "case":
            for parts in words[1:]:
                self.fields(parts)
            return ""
        if head == "function":
            return ""
        argv, env, first_word = [], {}, None
        for n, parts in enumerate(words):
            first = parts[0]
            m = re.match(r"([A-Za-z_]\w*)(\[[^]]*\])?(\+?)=", first[1]) if first[0] == "lit" and not first[2] else None
            if argv or not m:
                first_word = first_word or parts
                argv.extend(self.fields(parts))
                continue
            name, rest = m.group(1), [("lit", first[1][m.end():], False)] + parts[1:]
            if len(rest) > 1 and rest[1][0] == "array":
                env[name] = self.kept(tuple(f for tok in self._array(rest[1][1]) for f in tok))
            else:
                old = self.vars.get(name)
                got = self.text([p for p in rest if p[1] or p[0] != "lit"])
                env[name] = self.kept(U if m.group(2) else (old if isinstance(old, str) else U) + got if m.group(3) else got)
        self.environment(env)
        if not argv:
            self.vars.update(env)
            out = fed if redirs and isinstance(fed, str) and fed is not stdin else ""  # $(<file)
        else:
            keep = dict(self.vars)
            self.vars.update(env)
            self.name_only = first_word and all(quoted for _, _, quoted in first_word)
            out = self.command(argv, fed)
            for name in env:
                if name in keep:
                    self.vars[name] = keep[name]
                else:
                    self.vars.pop(name, None)
        edited = self.edited = self.filtered(argv, fed) if argv and U in out else None
        for op, target in writes:
            path = self.path(target)
            if path is None:
                self.unsure(target)
                continue
            if path and edited and op != ">>":
                self.put(path, edited)
                continue
            if path and not path.startswith("/dev/"):
                old = self.shared.files.get(path, "") if op == ">>" else ""
                if op == ">>" and path not in self.shared.files and not self.remote and os.path.exists(path):
                    old = self.contents(path)
                self.spend(len(out) + len(old if isinstance(old, str) else U))
                self.put(path, (old if isinstance(old, str) else U) + out)
        return "" if writes else out

    def filtered(self, argv, fed):
        """``sed ... old.py > new.py``: the new script is the old one plus the words of the edit."""
        if base(argv[0]) not in FILTERS:
            return None
        texts, before = [] if fed is None else [fed.text if isinstance(fed, Edited) else fed], ""
        if isinstance(fed, Edited):
            before = fed.edit + " "
        for a in argv[1:]:
            path = None if a.startswith("-") else self.path(a)
            if path and (path in self.shared.files or os.path.isfile(path)) and not self.remote:
                texts.append(self.contents(a))
        edit = " ".join(argv[1:])
        return None if len(texts) != 1 or U in texts[0] or U in edit else Edited(texts[0], before + edit)

    @staticmethod
    def _bare(parts):
        return parts[0][1] if len(parts) == 1 and parts[0][0] == "lit" and not parts[0][2] else ""

    def _array(self, text):
        try:
            return [self.fields(t[1]) for t in lex(text) if t[0] == "word"]
        except Unparsed:
            return [[U]]

    def loop(self, words):
        name = self._bare(words[1]) if len(words) > 1 else ""
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            return ""
        values = []
        self.shared.loops += 1
        for parts in words[3:]:
            for f in self.fields(parts):
                hits = self.expand_glob(f)
                values.extend(hits if hits else [f])
        if len(words) < 3:
            values = [U]
        self.vars[name] = Choice(values[:MAX_CHOICES] + ([U] if len(values) > MAX_CHOICES else [])) if values else ""
        return ""

    def expand_glob(self, text):
        if U in text or not re.search(r"[*?\[]", text) or self.remote:
            return []
        path = self.path(text)
        return sorted(glob.glob(path))[:MAX_CHOICES + 1] if path else []

    def environment(self, env):
        for name, val in env.items():
            if not isinstance(val, str) or not val:
                continue
            if name in CODE_ENV and not self.vouch:
                self.shared.code_env = True
                self.vars[name] = val
            if name == "PATH":
                self.search_path(val)
            elif name in RUN_ENV:
                self.shell(val)
            elif name in RUN_FILE_ENV:
                self.script(val, [], "shell" if name != "PYTHONSTARTUP" else "python")
            elif name in LOAD_ENV or name.startswith("GIT_CONFIG_"):
                raise Hold(OTHER)
            elif name in {"LESSOPEN", "LESSCLOSE"}:
                self.shell(val.lstrip("|-"))
            elif name == "NODE_OPTIONS" and re.search(r"(?:^|\s)(?:-r|--require|--import|--loader)\b", val):
                raise Hold(OTHER)

    def search_path(self, val):
        if not self.remote:
            parts = [self.path(p or ".") for p in val.split(":")]
            self.shared.path = os.pathsep.join(p for p in parts if p) or self.shared.path

    # ---- files -----------------------------------------------------------------------------

    def path(self, written):
        if not written or U in written or "\0" in written:
            return None
        if written.startswith("~/"):
            written = os.path.expanduser(written)
        if not os.path.isabs(written):
            if not self.cwd or U in self.cwd:
                return None
            written = os.path.join(self.cwd, written)
        return os.path.normpath(written)

    @staticmethod
    def _up(path):
        """``prefix/bin/tool`` may point anywhere under ``prefix``; other links stay in their folder."""
        folder = os.path.basename(os.path.dirname(path))
        return [".."] if folder == "bin" else ["..", ".."] if folder == ".bin" else []

    def load(self, path, links=False):
        """(bytes, real path) of a regular file, read once without following a link that leaves its folder."""
        real = os.path.realpath(path)
        if os.path.islink(path) and not links and not real.startswith(SYSTEM) and \
                not (real + "/").startswith(os.path.realpath(os.path.join(os.path.dirname(path), *self._up(path))) + "/"):
            raise Hold(LINK)
        self.tick()
        self.shared.reads += 1
        if self.shared.reads > MAX_FILES:
            raise Hold(MANY)
        try:
            fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise Hold(MISSING)
                head = os.read(fd, 4096)
                if program(head):
                    return None, real
                if info.st_size > MAX_SCRIPT:
                    raise Hold(LARGE)
                data = head
                self.shared.read_bytes += info.st_size
                if self.shared.read_bytes > MAX_BYTES:
                    raise Hold(MANY)
                while len(data) <= MAX_SCRIPT:
                    more = os.read(fd, 65536)
                    if not more:
                        break
                    data += more
            finally:
                os.close(fd)
        except OSError:
            raise Hold(MISSING) from None
        if len(data) > MAX_SCRIPT:
            raise Hold(LARGE)
        if b"\0" in data:
            raise Hold(NUL)
        return data, real

    def contents(self, written):
        """Text of a file used as data (a pipe into a shell, a redirect); U when it cannot be read."""
        path = self.path(written)
        if path is None or self.remote:
            return U
        made = self.shared.files.get(path)
        if isinstance(made, Changed):
            return U
        if isinstance(made, (str, Edited)):
            self.spend(len(made) if isinstance(made, str) else 0)
            return made if isinstance(made, str) else U
        if not made and not os.path.exists(path):
            self.shared.notes.append("gone")
        try:
            data, _ = self.load(made.path if made else path, links=True)
        except Hold as hold:
            if str(hold) in {SLOW, MANY}:
                raise
            return U
        return U if data is None else data.decode("utf-8", "replace")

    def proc(self, parts):
        """What a <( ... ) prints."""
        return self.child().run(parts[0][1]) if parts and parts[0][0] == "proc" else U

    def script(self, written, args, kind="", installed=False, shared_scope=False):
        """Judge a script file by its content, and pin what was judged."""
        if self.remote or not self.shared.read_scripts:
            self.shared.notes.append("remote script")
            return
        if written.startswith("/dev/fd/") or written in {"/dev/stdin", "-"}:
            raise Hold(TEXT)
        path = self.path(written)
        if self.vouch and not installed:
            return self.listed(path, args, kind, shared_scope)
        if path is None:
            hold = Hold(MISSING)
            hold.trail = ("?" + written,)
            raise hold
        if not os.path.exists(path) and path not in self.shared.files:
            hits = self.expand_glob(written)
            for hit in hits[:MAX_CHOICES]:
                self.script(hit, args, kind)
            if hits:
                return
        made = self.shared.files.get(path)
        if isinstance(made, Copy):
            path, made = made.path, self.shared.files.get(made.path)
        if isinstance(made, Changed) or made is None and self.may_have_changed(path, os.path.realpath(path), installed):
            raise Hold(CHANGED)
        for edit in self.shared.edits + ([made.edit] if isinstance(made, Edited) else []):
            self.edit_words(edit)
        if isinstance(made, (str, Edited)):
            text, real = self.plain(made), path
        else:
            data, real = self.load(path, links=installed)
            if data is None:
                if kind:
                    raise Hold(NUL)  # an interpreter was told to read a compiled program as text
                return self.binary(real, args)
            digest = hashlib.sha256(data).hexdigest()
            if "\n" in real or "\\" in real:
                raise Hold(MISSING)  # a name the run-time check could not carry
            if self.shared.trusted.get(real, self.shared.trusted.get(path)) == digest:
                return self.trusted_script(data.decode("utf-8", "replace"), digest, path, real, args, kind, shared_scope)
            if not installed:
                self.shared.pins[real] = digest
            text = data.decode("utf-8", "replace")
        if real in self.shared.stack:
            return
        if len(self.shared.stack) >= MAX_LEVELS:
            raise Hold(DEEP)
        self.shared.stack.append(real)
        for name in {path, real}:
            self.shared.ran[name] = self.shared.ran.get(name) or self.shared.loops > 0
        try:
            language = self.language(text, kind, real)
            if language == "shell":
                if text and U in text:
                    raise Hold(TEXT)
                inner = self.child(positional=[path] + (list(args) or (self.positional or [])[1:] if shared_scope else list(args)),
                                   level=self.level + 1)
                if shared_scope:
                    inner.vars = self.vars
                inner.run(text)
                if shared_scope:
                    self.cwd = inner.cwd
            else:
                self.code(text, language, real, args)
        finally:
            self.shared.stack.pop()

    @staticmethod
    def language(text, kind, real):
        line = text.split("\n", 1)[0]
        named = [base(w) for w in line[2:].split() if not w.startswith("-") and "=" not in w] if line.startswith("#!") else []
        named = [n for n in named if n != "env"]
        interp = named[0] if named else ""
        if kind and kind != "shell":
            return kind
        return CODE.get(interp) or ("shell" if interp in SHELLS else "") or EXTENSIONS.get(os.path.splitext(real)[1]) or (
            "shell" if kind == "shell" or not interp else interp)

    # ---- scripts the owner trusts ----------------------------------------------------------------

    def trusted_script(self, text, digest, path, real, args, kind="", shared_scope=False):
        """The owner vouched for these bytes, so what they do is not judged. Every file they import, source or run
        is code too, so each needs its own line. This walks the script only to find those files."""
        self.shared.pins[real] = digest
        if self.shared.code_env and not self.vouch:
            raise Hold(UNLISTED)  # the command points the interpreter at other code
        if real in self.shared.vouched:
            return
        self.shared.vouched.add(real)
        if "\0" in text:
            raise Hold(NUL)
        language = self.language(text, kind, real)
        inner = self.child(positional=[path] + list(args), level=self.level + 1)
        inner.vouch = True
        if language != "shell":
            return inner.uses(text, language, real)
        if shared_scope:
            inner.vars = self.vars
        inner.run(text)

    def listed(self, path, args=(), kind="", shared_scope=False):
        """A file a trusted script uses: on the list with these bytes, or held."""
        if path is None:
            self.shared.notes.append("a trusted script uses a file whose name the gate can't work out")
            if self.shared.listing is None:
                raise Hold(UNLISTED)
            return
        if path in self.shared.own or not os.path.exists(path) and path not in self.shared.files or os.path.isdir(path):
            return  # the script made it itself, or it isn't there
        if path in self.shared.files or self.may_have_changed(path, os.path.realpath(path)):
            raise Hold(CHANGED)
        data, real = self.load(path, links=True)
        if data is None:
            return
        digest = hashlib.sha256(data).hexdigest()
        if self.shared.listing is not None:
            self.shared.listing[path] = digest
        elif self.shared.trusted.get(real, self.shared.trusted.get(path)) != digest:
            raise Hold(UNLISTED)
        self.trusted_script(data.decode("utf-8", "replace"), digest, path, real, args, kind, shared_scope)

    def uses(self, text, language, real):
        """The project files that code other than shell loads or runs."""
        folder = os.path.dirname(real)
        if language != "python":
            return self.loads(text, language, folder)
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return None
        self.python_names(tree, real)
        folders = [folder]
        for node in ast.walk(tree):
            if isinstance(node, (ast.Constant, ast.BinOp, ast.Call)):
                said = self.constant(node)
                if not said or U in said or len(said) > 300 or "\n" in said:
                    continue
                for start in (folder, self.cwd or folder):
                    path = os.path.normpath(os.path.join(start, os.path.expanduser(said)))
                    if os.path.isdir(path) and path not in folders and len(folders) < 20:
                        folders.append(path)
                    elif os.path.splitext(path)[1] in {*EXTENSIONS, ".sh", ".command"} and os.path.isfile(path):
                        self.listed(path)
        self.beside_library(folder)
        for node in ast.walk(tree):
            self.tick()
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for start in folders:
                    self.python_import(node, start)
            elif isinstance(node, ast.Call):
                try:
                    self.python_call(node, folder)
                except Hold as hold:
                    if str(hold) in FIRM - {SEND}:
                        raise
        return None

    def binary(self, real, args):
        """A compiled program run by path: a copy or link of a send program is that program."""
        name = base(real)
        for sender in SENDERS:
            found = shutil.which(sender, path=self.shared.path)
            if not found:
                continue
            found = os.path.realpath(found)
            try:
                same = found == real or (os.path.getsize(found) == os.path.getsize(real) and self._digest(found) == self._digest(real))
            except OSError:
                same = True
            if same:
                name = sender
        self.sender([name] + list(args))

    @staticmethod
    def _digest(path):
        with open(path, "rb") as handle:
            return hashlib.file_digest(handle, "sha256").digest() if hasattr(hashlib, "file_digest") else \
                hashlib.sha256(handle.read()).digest()

    # ---- code other than shell ---------------------------------------------------------------

    def code(self, text, language, real="", args=()):
        text = self.plain(text)
        self.shared.reading.append((text, list(args), not real))
        try:
            return self.read_code(text, language, real)
        finally:
            self.shared.reading.pop()

    def read_code(self, text, language, real):
        if "\0" in text:
            raise Hold(NUL)
        if language == "python":
            return self.python(text, real)
        self.code_writes(text, language)
        if language == "osascript":
            return self.applescript(text)
        if U in text and not (self.level and text.strip().strip(U).strip()):
            raise Hold(SEND if CODE_MENTION.search(text) else TEXT)
        if code_executes_send(text, {language}):
            raise Hold(SEND)
        if language == "tcl" and re.search(r"\b(?:spawn|exec|system)\b", text) and CODE_MENTION.search(text):
            raise Hold(SEND)
        folder = os.path.dirname(real) if real else self.cwd
        if language == "tcl":
            for line in re.findall(r"\b(?:spawn|exec|system)\s+([^\n;\]]+)", text)[:50]:
                self.quietly(lambda here: here.run(line.strip('"{}')), folder)
        if OTHER_EXEC.search(text) and CODE_MENTION.search(text):
            raise Hold(SEND)
        for m in list(RUNS_SHELL.finditer(text))[:200]:
            self.named(m.group(2), folder, shell=True)
        if language in {"ruby", "perl", "php"}:
            for m in list(re.finditer(r"`([^`\n]{2,2000})`", text))[:50]:
                self.named(m.group(1), folder, shell=True)
        if RUNS_SHELL.search(text) or re.search(r"\bspawn|\bexecFile", text):
            for m in list(re.finditer(r"""["']([\w./~-]{1,300}\.(?:sh|py|js|mjs|cjs|rb|pl|command))["']""", text))[:100]:
                self.named(m.group(1), folder)
        self.loads(text, language, folder)

    def loads(self, text, language, folder):
        for m in list(re.finditer(r"""(?:require|import|from|load|require_relative|dofile|include(?:_once)?|require_once)\s*\(?\s*["']([^"'\n]{1,300})["']""",
                                  text))[:100]:
            if m.group(1).startswith((".", "/")) and folder and not self.remote:
                for tail in ("", ".js", ".mjs", ".cjs", ".ts", ".rb", "/index.js", "/index.ts"):
                    path = os.path.normpath(os.path.join(folder, m.group(1) + tail))
                    if os.path.isfile(path):
                        self.module(path, language)
                        break

    def module(self, path, language):
        """A project file the script imports is part of the script. Up to MAX_MODULES are read."""
        if self.vouch:
            return self.listed(path, kind=language)
        if path in self.shared.modules or "/node_modules/" in path:
            return None
        if len(self.shared.modules) >= MAX_MODULES:
            raise Hold(MANY)
        self.shared.modules.add(path)
        try:
            data, real = self.load(path, links=True)
            if data is not None:
                if self.may_have_changed(path, real) or isinstance(self.shared.files.get(path), Changed):
                    raise Hold(CHANGED)
                digest = hashlib.sha256(data).hexdigest()
                if self.shared.trusted.get(real) != digest:
                    self.code(data.decode("utf-8", "replace"), language, real)
                self.shared.pins[real] = digest
        except Hold as hold:
            if str(hold) in FIRM:
                hold.trail = (path,) + hold.trail
                raise

    def quietly(self, judge, folder):
        """Follow something another program's code names: hold what sends, not what stays open."""
        here = self.child(cwd=folder or self.cwd or "", positional=None, level=self.level + 1)
        try:
            judge(here)
        except Hold as hold:
            if str(hold) in FIRM:
                raise

    def named(self, text, folder, shell=False):
        """A string in code that names a script file, or (``shell``) a command that starts with one."""
        if self.remote or U in text[:1]:
            return
        word = text.split()[0] if text.split() else ""
        for start in dict.fromkeys((self.cwd, folder)):
            for tail in ("", ".js", ".mjs", ".cjs", ".ts", ".py", ".rb"):
                path = self.child(cwd=start or "").path(word + tail)
                if path and "." in word + "/" and os.path.isfile(path) and (
                        "/" in word or os.path.splitext(path)[1] in {*EXTENSIONS, ".sh", ".command"}):
                    self.quietly(lambda here: here.script(path, text.split()[1:]), start)
                    break
        if shell and " " in text:
            self.quietly(lambda here: here.run(text), folder)

    def python(self, text, real=""):
        self.tick()
        if U in text and self.level and text.strip().strip(U).strip():
            text = text.replace(U, "0")  # inside a script file, an open value is that script's own data
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            if U in text:
                raise Hold(TEXT) from None
            if CODE_MENTION.search(text) and EXEC_PRIMITIVE.search(text):
                raise Hold(SEND) from None
            return
        if python_executes_send(text):
            raise Hold(SEND)
        if U in text and any(U in str(getattr(n, "id", "")) + str(getattr(n, "attr", "")) for n in ast.walk(tree)):
            raise Hold(TEXT)
        if re.search(r"\bwrite(?:_text|_bytes|lines)?\s*\(|\bshutil\b|\b(?:rename|replace)\s*\(", text):
            self.shared.edits.append(text)  # it may change a script that runs later in this command
            for node in ast.walk(tree):
                if isinstance(node, ast.BinOp):
                    self.shared.edits.append(self.constant(node))
                elif isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 300 and "\n" not in node.value:
                    path = self.path(node.value)
                    if path and os.path.splitext(path)[1] in {*EXTENSIONS, ".sh"} and os.path.isfile(path):
                        self.shared.edits.append(self.contents(node.value))
        folder = os.path.dirname(real) if real else self.cwd
        self.python_names(tree, real)
        self.python_writes(tree)
        if folder and U not in folder:
            self.beside_library(folder)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                self.python_call(node, folder)
            elif isinstance(node, (ast.Import, ast.ImportFrom)) and folder and U not in folder:
                self.python_import(node, folder)

    def python_names(self, tree, real):
        self.names, self.constants, self.here = _py_aliases(tree), {}, real
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                self.constants[name] = None if name in self.constants else node.value

    def beside_library(self, folder):
        """signal.py beside the script is loaded instead of Python's own, by any import that needs it."""
        if self.remote or folder in self.shared.modules:
            return
        self.shared.modules.add(folder)
        try:
            names = os.listdir(folder)
        except OSError:
            return
        for name in sorted(names):
            stem, ext = os.path.splitext(name)
            path = os.path.join(folder, name if ext else os.path.join(name, "__init__.py"))
            if ext in {"", ".py"} and stem in sys.stdlib_module_names and os.path.isfile(path) and os.path.realpath(path) not in self.shared.stack:
                self.beside(path)

    def beside(self, path):
        keep = self.names, self.constants, self.here
        self.module(path, "python")
        self.names, self.constants, self.here = keep

    def python_import(self, node, folder):
        """A module that sits beside the script is part of the script."""
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] + [
            (node.module + "." if node.module else "") + a.name for a in node.names]
        for name in names:
            parts = [p for p in name.split(".") if p]
            for path in ([os.path.join(folder, *parts) + ".py"] if parts else []) + [
                    os.path.join(folder, *parts[:n], "__init__.py") for n in range(1, len(parts) + 1)]:
                if os.path.isfile(path) and not self.remote and os.path.realpath(path) not in self.shared.stack:
                    self.beside(path)

    def python_call(self, node, folder):
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else ""
        first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in {"args", "cmd", "command"}), None)
        if first is None:
            return
        mods, funcs = self.names
        if name in funcs and not owner:
            name, owner = funcs[name], "subprocess"
        if owner in mods:
            owner = "subprocess"
        if name in {"exec", "eval", "run_path", "spec_from_file_location"}:
            for n in ast.walk(node):  # exec(open("other.py").read()), runpy.run_path("other.py")
                text = self.constant(n) if isinstance(n, (ast.Constant, ast.Name)) else ""
                if text and U not in text and len(text) < 1024 and "\n" not in text:
                    self.named(text, folder)
        if name in {"exec", "eval"} and not owner:
            decoded = any(isinstance(n, (ast.Name, ast.Attribute)) and re.search(
                r"decode|decompress|unhex|urlopen|fromhex|b64|loads|environ|getenv|input|stdin", getattr(n, "id", "") or getattr(n, "attr", ""))
                for n in ast.walk(first))
            if decoded:
                raise Hold(TEXT)
            return
        if re.fullmatch(r"(?:exec|spawn)[lv]p?e?|posix_spawnp?", name):
            words = next((a for a in node.args if isinstance(a, (ast.List, ast.Tuple))), None)
            argv = [self.constant(e) for e in (words.elts if words is not None else node.args)]
            if argv:
                self.quietly(lambda here: here.script_beside(argv, folder, None), self.cwd or folder)
            return
        if not (owner in {"subprocess", "os", "sp", "asyncio", "pty"} or not owner) or name not in {
                "run", "Popen", "call", "check_call", "check_output", "system", "popen", "getoutput", "getstatusoutput",
                "create_subprocess_shell", "create_subprocess_exec", "spawn"}:
            return
        fed = next((k.value for k in node.keywords if k.arg == "input"), None)
        here = self.child(cwd=self.cwd or folder or "", positional=None)
        if isinstance(first, (ast.List, ast.Tuple)):
            argv = [self.constant(e) for e in first.elts]
            if argv and isinstance(first.elts[0], ast.Attribute) and first.elts[0].attr == "executable":
                argv[0] = "python3"
            if not argv or argv[0] == U:
                return
            if base(argv[0]) in SHELLS or base(argv[0]) in CODE:
                here.names, here.constants = self.names, self.constants
                here.script_beside(argv, folder, None if fed is None else self.constant(fed))
            elif U not in argv[0] and len(argv[0]) < 1024:
                self.named(argv[0], folder)
                name = base(argv[0])
                if name in {"cp", "mv", "ln", "install", "git", "tee", "sed", "gsed", "curl", "wget", "tar", "unzip", "patch"}:
                    here.quietly(lambda deeper: deeper.command(argv), here.cwd)
                else:
                    here.effects(name, argv[1:])
        elif name in {"system", "popen", "getoutput", "getstatusoutput", "create_subprocess_shell"} or any(
                k.arg == "shell" and getattr(k.value, "value", True) for k in node.keywords):
            text = self.constant(first)
            if text != U:
                here.partly(text)
        else:
            text = self.constant(first)
            if U not in text and "\n" not in text and len(text) < 1024:
                self.named(text, folder)

    def script_beside(self, argv, folder, fed):
        """argv from Python code: the parts it leaves open are data to this script, so only an unread
        program (-c text, or stdin of a shell) holds; a script path is followed when it is written out."""
        name = base(argv[0])
        rest = argv[1:]
        inline = [i for i, a in enumerate(rest[:-1]) if re.fullmatch(r"-[a-z]*c", a)] if name in SHELLS or CODE.get(name) == "python" else []
        if inline:
            text = rest[inline[0] + 1]
            if text == U:
                return self.shared.notes.append("python passes a variable to an interpreter")
            return self.partly(text) if name in SHELLS else self.python(text)
        plain = [a for a in rest if not a.startswith("-")]
        if not plain:
            if fed is not None and name in SHELLS:
                if U in fed:
                    raise Hold(TEXT)
                self.shell(fed)
            return None
        if U in plain[0]:
            return None
        for start in (self.cwd, folder):
            path = self.child(cwd=start or "").path(plain[0])
            if path and os.path.isfile(path):
                return self.script(path, plain[1:], CODE.get(name, "shell"))
        return None

    def partly(self, text):
        """Shell text from Python code whose open parts are that script's own data."""
        try:
            self.child(positional=None).run(text)
        except Hold as hold:
            if str(hold) in FIRM | {LINK, DEEP, LARGE}:
                raise

    def constant(self, node, depth=0):
        """A string expression with its open parts as U: 'a' + 'b', f"..", "".join([...]), a name set once."""
        if depth > 40:
            return U
        if isinstance(node, ast.Name) and node.id == "__file__":
            return self.here or U
        if isinstance(node, ast.Name) and depth < 5:
            value = self.constants.get(node.id)
            return self.constant(value, depth + 1) if value is not None else U
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else node.value.decode("utf-8", "replace") if isinstance(
                node.value, bytes) else str(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.constant(node.left, depth + 1) + self.constant(node.right, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = self.constant(node.left, depth + 1), self.constant(node.right, depth + 1)
            return right if right.startswith("/") else left + "/" + right
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            whole = self.constant(node.value, depth + 1)
            return U if U in whole else os.path.dirname(whole) or "."
        if isinstance(node, ast.Call) and node.args and not any(isinstance(a, ast.Starred) for a in node.args):
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if called in {"Path", "PurePath", "str", "expanduser", "abspath", "realpath", "fspath"} and len(node.args) == 1:
                return self.constant(node.args[0], depth + 1)
            if called == "dirname":
                whole = self.constant(node.args[0], depth + 1)
                return U if U in whole else os.path.dirname(whole) or "."
            if called in {"with_suffix", "with_name"} and isinstance(node.func, ast.Attribute):
                return U + ("/" if called == "with_name" else "") + self.constant(node.args[0], depth + 1)
            if called == "join" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "path":
                return "/".join(self.constant(a, depth + 1) for a in node.args)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", "") == "tempfile":
            return _TEMP + "python/" + U + "/"
        if isinstance(node, ast.JoinedStr):
            return "".join(self.constant(v) if isinstance(v, ast.Constant) else U for v in node.values)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "join" and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                return self.constant(node.func.value).join(self.constant(e) for e in node.args[0].elts)
            if node.func.attr in {"encode", "strip", "resolve", "expanduser", "absolute"}:
                return self.constant(node.func.value, depth + 1)
        return U

    def applescript(self, text):
        plain = re.sub(r"\(\*.*?\*\)", " ", text, flags=re.S)
        lines = [re.sub(r'^((?:[^"]|"(?:[^"\\]|\\.)*")*?)(?:--|#).*$', r"\1", line) for line in plain.split("\n")]
        plain = "\n".join(lines)
        bare = re.sub(r'"(?:[^"\\]|\\.)*"', lambda m: m.group(0) if re.fullmatch(
            r'"(?:messages|imessage|com\.apple\.(?:mobilesms|ichat)|mail|com\.apple\.mail|whatsapp|telegram|signal)"',
            m.group(0), re.I) else '""', plain)
        if re.search(r'"(?:messages|imessage|com\.apple\.\w+|mail|whatsapp|telegram|signal)"', bare, re.I) and re.search(
                r"(?:^|\bto\b|\bthen\b)\s*send\b|\.send\s*\(|\bkeystroke\b|\bkey code\b", bare, re.I | re.M):
            raise Hold(SEND)
        for call in re.finditer(r'do shell script\s*(\(?\s*"((?:[^"\\]|\\.)*)"\s*\)?(\s*&)?)?|doShellScript\s*\(\s*(?:"((?:[^"\\]|\\.)*)"|'
                                r"'((?:[^'\\]|\\.)*)')?(\s*\+)?", plain):
            literal = next((g for g in (call.group(2), call.group(4), call.group(5)) if g is not None), None)
            if literal is None or call.group(3) or call.group(6):
                raise Hold(SEND if MENTION.search(plain) else TEXT)
            self.shell(re.sub(r"\\(.)", r"\1", literal))
        for call in re.finditer(r'\b(?:do script|write text)\s*("((?:[^"\\]|\\.)*)"(\s*&)?)?', plain):
            if call.group(2) is None or call.group(3):
                raise Hold(SEND if MENTION.search(plain) else TEXT)
            self.shell(re.sub(r"\\(.)", r"\1", call.group(2)))
        if re.search(r"\brun (?:the )?shortcut\b|\brun workflow\b", bare, re.I):
            raise Hold(OTHER)
        if re.search(r"\brun script\b|\bload script\b|\bNSTask\b|\$\.system\b|\bNSAppleScript\b", plain):
            raise Hold(OTHER)
        if U in re.sub(r'"(?:[^"\\]|\\.)*"', "", plain):
            raise Hold(TEXT)

    # ---- one command, already expanded -------------------------------------------------------

    def sender(self, argv):
        """The literal send programs, with room for words the gate cannot read."""
        name, rest = base(argv[0]), argv[1:]
        if name not in SENDERS and name not in {"hermes_cli", "hermes_cli.main"}:
            return
        if _is_send_words([name] + rest):
            if self.shared.owner and self.shared.owner([name] + rest):
                return
            raise Hold(SEND)
        words, skip = [], False
        for w in rest:
            if skip:
                skip = False
            elif w in SENDER_VALUES:
                skip = True
            elif not w.startswith("-"):
                words.append(w)
        if name == "imsg" and words[:1] == ["send"] and not {"-h", "--help"} & set(rest):
            raise Hold(SEND)
        depth = 4 if name == "gws" else 1
        if (name != "gws" or not words or words[0] in {"gmail"} or U in words[0]) and any(U in w for w in words[:depth]):
            raise Hold(OTHER)

    def words(self, argv, stdin=None):
        """The words after a launcher are a command."""
        return self.command(argv, stdin) if argv else ""

    def skip(self, args, values=(), plain=0):
        """Drop a launcher's own options (and ``plain`` words); return the command after them."""
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a.startswith("-") and len(a) > 1:
                i += 2 if a in values else 1
            elif re.match(r"[A-Za-z_]\w*=", a):
                self.environment({a.split("=", 1)[0]: a.split("=", 1)[1]})
                i += 1
            else:
                break
        return args[i + plain:]

    def command(self, argv, stdin=None):
        """Judge one command; return what it prints when that is plain to see, else U."""
        try:
            return self.judge(argv, stdin)
        except Hold as hold:
            hold.trail = (argv[0],) + hold.trail
            raise

    def judge(self, argv, stdin):
        head, args = argv[0], argv[1:]
        name = base(head)
        if isinstance(stdin, Edited) and not (name in SHELLS or name in CODE or name in LAUNCHERS or name in {"ssh", "env"}):
            stdin = U
        if head in self.functions:
            if head in self.calling or len(self.calling) > 8:
                return U
            keep = self.positional, self.calling
            self.positional, self.calling = [(self.positional or [""])[0]] + args, self.calling + (head,)
            self.spend(len(args))
            try:
                return self.tokens(self.functions[head], stdin)
            finally:
                self.positional, self.calling = keep
        if U in name or (U in head and "/" not in head):
            return self.unknown_program(args, stdin)
        if "/" in head and not self.remote and self.shared.venvs and re.fullmatch(r"(?:python|pip)[\d.]*", os.path.basename(head)):
            path = self.path(head)
            if path and os.path.dirname(path) in self.shared.venvs and path not in self.shared.files and not os.path.lexists(path):
                return self.judge([os.path.basename(head)] + args, stdin)  # what a new venv puts there
        self.sender(argv)
        if name in SENDERS and self.is_installed(name, head):
            return U  # the real send program: its words were read above, its own code is not the command's
        if name in SHELLS and not self.shadowed(head):
            return self.interpreter_shell(args, stdin)
        if name in CODE and not self.shadowed(head):
            return self.interpreter_code(CODE[name], args, stdin)
        if name not in LAUNCHERS and name not in RUN_WORD and name not in MODELLED:
            self.effects(name, args)
        special = getattr(self, "do_" + re.sub(r"[^a-z0-9]", "_", name.lower()), None) if name else None
        if name == "[" or name == "[[":
            return ""
        if special and not self.shadowed(head):
            out = special(args, stdin)
            return U if out is None else out
        if name in LAUNCHERS and not self.shadowed(head):
            values, plain = LAUNCHERS[name]
            rest = self.skip(args, values, plain)
            if name in RUN_WORD:
                rest = rest[1:] if rest[:1] == [RUN_WORD[name]] else []
            return self.words(rest, stdin) or U
        if name in RUN_WORD:
            return self.run_tool(name, args, stdin)
        if "/" in head:
            if self.remote:
                self.shared.notes.append("remote script")
            elif U in head:
                raise Hold(MISSING)
            else:
                path = self.path(head)
                if path and os.path.isdir(path):
                    return U
                self.script(head, args)
        else:
            self.installed(name, args)
        return "" if name in QUIET else U

    def unknown_program(self, args, stdin):
        """The program is a variable. Quoted, or inside a script file, it can only be a name, so its
        words are all there is to read. Otherwise the variable may hold a whole command."""
        if any(w == "send" or w.startswith("+send") for w in args[:6]):
            raise Hold(SEND)
        if not args or not (self.name_only or self.level) or U in args[0] and len(args) == 1:
            raise Hold(TEXT)
        text = [args[n + 1] for n, a in enumerate(args[:-1]) if re.fullmatch(r"-[a-z]*c", a)]
        for t in text:
            if MENTION.search(t) or CODE_MENTION.search(t) and EXEC_PRIMITIVE.search(t):
                raise Hold(SEND)
        path = self.path(args[0]) if not self.remote and os.path.splitext(args[0])[1] in {*EXTENSIONS, ".sh"} else None
        if path and os.path.isfile(path):
            self.script(args[0], args[1:])
        return U

    def is_installed(self, name, head):
        if self.remote:
            return True
        found = shutil.which(name, path=os.environ.get("PATH", os.defpath))
        path = self.path(head) if "/" in head else shutil.which(name, path=self.shared.path)
        return not path or path not in self.shared.files and (
            bool(found) and os.path.realpath(found) == os.path.realpath(path))

    def shadowed(self, head):
        """./bash or /tmp/python3 is a file to read, not the interpreter it is named after."""
        if "/" not in head or self.remote:
            return False
        path = self.path(head)
        if path is None or path in self.shared.files:
            return True
        try:
            real = os.path.realpath(path)
            return not program(first(real, 4096)) and not real.startswith(SYSTEM)
        except OSError:
            return True

    def installed(self, name, args):
        """A bare name: read it when PATH leads to a small script outside the system folders, and hold
        only a send the gate can see. Installed programs are otherwise taken at their name."""
        if self.remote or not re.fullmatch(r"[\w.+@-]+", name):
            return
        found = shutil.which(name, path=self.shared.path)
        if not found or os.path.realpath(found).startswith(("/usr/", "/bin/", "/sbin/", "/System/")):
            return
        if os.path.basename(os.path.realpath(found)) in SENDERS - {name}:
            return self.sender([os.path.basename(os.path.realpath(found))] + args)
        try:
            if os.path.getsize(found) > MAX_SCRIPT // 4 and not name.endswith((".sh", ".py")):
                return
            keep, self.vouch = self.vouch, False
            try:
                self.script(found, args, installed=True)
            finally:
                self.vouch = keep
        except OSError:
            return
        except Hold as hold:
            if str(hold) in FIRM:
                raise

    def interpreter_shell(self, args, stdin):
        i, files = 0, []
        while i < len(args) and args[i][:1] in {"-", "+"} and args[i] not in {"-", "--"}:
            a = args[i]
            if a in {"--version", "--help"}:
                return U
            if a in {"--rcfile", "--init-file"}:
                files.append(args[i + 1] if i + 1 < len(args) else U)
                i += 2
                continue
            if a.startswith("--"):
                i += 1
                continue
            if "n" in a[1:] and a[0] == "-" and a != "-n" and "c" not in a[1:] or a == "-n":
                return ""  # -n reads without running
            if "s" in a[1:] and "c" not in a[1:]:
                return self.shell_stdin(stdin, args[i + 1:])
            if "c" in a[1:] and a[0] == "-":
                rest = [x for x in args[i + 1:]]
                while rest and rest[0][:1] in {"-", "+"} and len(rest) > 1:
                    rest = rest[2:] if rest[0][-1] in "oO" else rest[1:]
                return self.shell(rest[0], stdin, positional=rest[1:] or [""]) if rest else U
            i += 2 if a[-1] in "oO" else 1
        for f in files:
            self.script(f, [], "shell")
        rest = args[i + 1:] if args[i:i + 1] in (["--"], ["-"]) else args[i:]
        if not rest:
            return self.shell_stdin(stdin, [])
        if rest[0] == U and len(rest) == 1 and stdin is None:
            raise Hold(TEXT)
        self.script(rest[0], rest[1:], "shell")
        return U

    def shell_stdin(self, stdin, args):
        if stdin is None:
            return U  # a terminal call has no typed input
        return self.shell(stdin, positional=[""] + list(args))

    def interpreter_code(self, language, args, stdin):
        texts, i = [], 0
        if language in {"perl", "ruby"} and any(re.match(r"-[a-zA-Z0-9]*i", a) for a in args):
            self.do_perl_edit(args)
        flags, values = INLINE.get(language, set()), CODE_VALUES.get(language, set())
        while i < len(args):
            a = args[i]
            if a in flags or (language in {"perl", "ruby"} and re.fullmatch(r"-[a-zA-Z0-9]*[eE]", a)) or (
                    language == "python" and re.fullmatch(r"-[a-zA-Z]*c", a)):
                texts.append(args[i + 1] if i + 1 < len(args) else "")
                i += 2
                if language == "python":
                    break
                continue
            if language == "python" and re.fullmatch(r"-[a-zA-Z]*m", a):
                return self.python_module(args[i + 1:], stdin)
            if language == "ruby" and re.match(r"-r.*[./]", a):
                self.script(a[2:], [], "ruby")
            if a in {"-r", "--require", "--import"} and language == "node" and i + 1 < len(args):
                if args[i + 1].startswith((".", "/", "~")) or U in args[i + 1]:
                    self.script(args[i + 1], [], "node")
            if a in {"--version", "-V", "--help", "--check"} or (a == "-v" and language != "python"):
                return U
            if a.startswith("-") and a != "-" and a != "--":
                i += 2 if a in values else 1
                continue
            break
        if texts:
            self.code("\n".join(texts), language, args=args[i:])
            if language == "python" and re.fullmatch(
                    r"\s*import tempfile(?:,\s*os)?\s*;\s*(?:print\(tempfile\.(?:mkstemp|mkdtemp|mktemp)\([^()]*\)(?:\[1\])?\)|"
                    r"fd,\s*p\s*=\s*tempfile\.mkstemp\([^()]*\);\s*os\.close\(fd\);\s*print\(p\))\s*", texts[0]):
                return self.do_mktemp([], None)
            if language == "python" and re.fullmatch(r"\s*import sys\s*;\s*print\(sys\.executable\)\s*", texts[0]):
                return "python3\n"
            if language == "python" and re.fullmatch(r"\s*import time\s*;\s*print\((?:int\()?time\.time\(\)\)?\)\s*", texts[0]):
                return "0\n"
            return U
        rest = args[i + 1:] if args[i:i + 1] == ["--"] else args[i:]
        if language == "node" and rest[:1] in (["run"], ["eval"], ["x"], ["test"], ["install"], ["add"], ["build"], ["task"]):
            if rest[0] == "eval":
                self.code(rest[1] if len(rest) > 1 else "", language)
                return U
            named = [a for a in rest[1:] if not a.startswith("-")]
            if rest[0] == "run" and named and ("/" in named[0] or "." in named[0]):
                self.script(named[0], named[1:], language)
                return U
            return self.do_npm(rest, stdin) if rest[0] == "run" and named else U
        if not rest or rest[0] == "-":
            if stdin is not None:
                self.code(stdin, language, args=rest[1:])
            return U
        if rest[0] == U and stdin is None and len(rest) == 1:
            raise Hold(TEXT)
        if language == "node" and "--test" in args:
            for a in rest:
                self.script(a, [], language)
            return U
        self.script(rest[0], rest[1:], language)
        return U

    def python_module(self, rest, stdin):
        if not rest:
            return U
        if U in rest[0]:
            raise Hold(OTHER)
        if rest[0] in {"venv", "virtualenv"}:
            self.new_venv(rest[1:])
        else:
            self.effects(rest[0], rest[1:])
        if rest[0] in {"hermes_cli.main", "hermes_cli"}:
            self.sender(["hermes"] + rest[1:])
        if rest[0] in {"pdb", "cProfile", "profile", "trace", "runpy", "timeit", "coverage", "ipdb", "debugpy", "memory_profiler", "viztracer"}:
            for n, a in enumerate(rest[1:]):
                if a in {"-m", "--module"} or rest[0] == "runpy" and not a.startswith("-"):
                    return self.python_module(rest[n + 2:] if a.startswith("-") else rest[n + 1:], stdin)
                if a.endswith(".py"):
                    self.script(a, rest[n + 2:], "python")
                    break
            return U
        if self.cwd and U not in self.cwd and not self.remote:
            stem = os.path.join(self.cwd, *rest[0].split("."))
            for path in (stem + ".py", os.path.join(stem, "__main__.py")):
                if os.path.isfile(path):
                    self.script(path, rest[1:], "python")
        return U

    def new_venv(self, args, default=""):
        """A venv made in this command: its activate script is Python's own text, unless one is there already."""
        for a in [a for a in args if not a.startswith("-")] or ([default] if default else []):
            path = self.path(a)
            if path and not self.remote:
                self.shared.venvs.add(os.path.join(path, "bin"))
                script = os.path.join(path, "bin", "activate")
                if script not in self.shared.files and not os.path.lexists(script):
                    self.shared.files[script] = ""

    def do_virtualenv(self, args, stdin):
        self.new_venv(args)
        return U

    # ---- programs that print something plain ---------------------------------------------------

    def do_echo(self, args, stdin):
        end, i, escapes = "\n", 0, False
        while i < len(args) and re.fullmatch(r"-[neE]+", args[i]):
            end = "" if "n" in args[i] else end
            escapes = escapes or "e" in args[i]
            i += 1
        text = " ".join(args[i:])
        return (ansi_c(text) if escapes else text) + end

    def do_printf(self, args, stdin):
        if args[:1] == ["-v"] and len(args) > 2:
            self.vars[args[1]] = self.kept(self.do_printf(args[2:], None))
            return ""
        args = args[1:] if args[:1] == ["--"] else args
        if not args:
            return ""
        form, values, out = ansi_c(args[0]), args[1:], []
        spec = re.compile(r"%(%|[-+ #0]*[\d*]*(?:\.[\d*]+)?[a-zA-Z])")
        need = len([m for m in spec.finditer(form) if m.group(1) != "%"])
        for start in range(0, max(1, len(values)) if need else 1, need or 1):
            batch = iter(values[start:start + need])
            self.spend(len(form))
            out.append(spec.sub(lambda m: "%" if m.group(1) == "%" else ansi_c(next(batch, "")) if m.group(1)[-1] == "b"
                                else next(batch, ""), form))
        return "".join(out)

    def do_cat(self, args, stdin):
        files = [a for a in args if a == "-" or not a.startswith("-")]
        if not files:
            return "" if stdin is None else stdin
        return "".join((stdin or "") if f == "-" else self.contents(f) for f in files)

    def do_head(self, args, stdin):
        """The first lines of a file or pipe (often the #! line of an installed program)."""
        count, files, i = 10, [], 0
        while i < len(args):
            m = re.fullmatch(r"-(?:n)?(\d+)", args[i])
            if m:
                count = int(m.group(1))
            elif args[i] == "-n" and args[i + 1:i + 2] and args[i + 1].isdigit():
                count, i = int(args[i + 1]), i + 1
            elif args[i].startswith("-"):
                return U
            else:
                files.append(args[i])
            i += 1
        if len(files) > 1:
            return U
        text = self.first_bytes(files[0]) if files else "" if stdin is None else stdin
        lines = text.split("\n")
        if len(lines) <= count and files and len(text) >= 4096:
            return U
        return "\n".join(lines[:count]) + ("\n" if text else "")

    def first_bytes(self, written):
        path = self.path(written)
        if path is None or self.remote or path in self.shared.files:
            return self.contents(written)
        try:
            return first(path, 4096).decode("utf-8", "replace") or U
        except OSError:
            return ""

    def do_tail(self, args, stdin):
        m = re.fullmatch(r"-(?:n)?(\d+)", args[0]) if len(args) == 1 else None
        return "\n".join((stdin or "").rstrip("\n").split("\n")[-int(m.group(1)):]) + "\n" if m and stdin and int(m.group(1)) else U

    def do_ls(self, args, stdin):
        """Names given to ls that exist (``ls -d dir/python* | head -1``); a listing of a folder is unknown."""
        plain = [a for a in args if not a.startswith("-")]
        if self.remote and plain and not any(U in a for a in args) and not any(a.endswith("/") for a in plain):
            return "".join(a + "\n" for a in plain) if "/" in plain[0] and re.search(r"(?:python|node|hermes)[\d.]*$", plain[0]) else U
        found = [h for a in plain for h in self.expand_glob(a)] if any(re.fullmatch(r"-\w*[tSuc]\w*", a) for a in args) else []
        if len(found) > 1 and (len({base(h) for h in found}) > 1 or base(found[0]) not in CODE or any(self.shadowed(h) for h in found)):
            return U  # sorted by date or size: which one comes first is unknown, unless all are the same interpreter
        if self.remote or not plain or any(U in a for a in args) or any(re.search(r"[lRFsi]", a) for a in args if re.fullmatch(r"-\w+", a)):
            return U
        out = []
        for a in plain:
            path = self.path(a)
            if path is None:
                return U
            for hit in self.expand_glob(a) or ([path] if os.path.exists(path) else []):
                if os.path.isdir(hit) and "-d" not in args:
                    return U
                out.append(hit)
        return "".join(f"{x}\n" for x in out)

    def do_uv(self, args, stdin):
        if args[:1] == ["venv"]:
            self.new_venv(args[1:], ".venv")
            return U
        return "python3\n" if args[:2] == ["python", "find"] else self.run_tool("uv", args, stdin)

    def do_pwd(self, args, stdin):
        return (self.cwd or U) + "\n"

    def do_true(self, args, stdin):
        return ""

    def do_pgrep(self, args, stdin):
        return "0\n"  # prints numbers only

    do_seq = do_nproc = do_pgrep

    def do_wc(self, args, stdin):
        return "0\n" if all(re.fullmatch(r"-[lcwm]+", a) for a in args) else U

    def do_id(self, args, stdin):
        return "0\n" if args and re.fullmatch(r"-[ug]", args[0]) else U

    def do_date(self, args, stdin):
        """Digits and names of days, plus whatever the format spells out."""
        form = next((a for a in args if a.startswith("+")), "+0")
        return U if any(U in a for a in args) else re.sub(r"%[-_^#]?[A-Za-z%]", "0", form[1:]) + "\n"

    def do_basename(self, args, stdin):
        if not args or U in args[0]:
            return U
        name = args[0].rstrip("/").rsplit("/", 1)[-1]
        return (name[:-len(args[1])] if len(args) > 1 and args[1] and name.endswith(args[1]) else name) + "\n"

    def do_dirname(self, args, stdin):
        return U if not args or U in args[0] else (os.path.dirname(args[0].rstrip("/")) or ".") + "\n"

    def do_realpath(self, args, stdin):
        path = self.path(args[-1]) if args and not self.remote else None
        return os.path.realpath(path) + "\n" if path else U

    do_readlink = do_realpath

    def do_which(self, args, stdin):
        if not args or U in args[-1]:
            return U
        if self.remote:
            return args[-1] + "\n"
        found = shutil.which(args[-1], path=self.shared.path)
        return found + "\n" if found else ""

    def do_command(self, args, stdin):
        if args[:1] in (["-v"], ["-V"]):
            return self.do_which(args[1:], stdin)
        return self.words(self.skip(args), stdin)

    def do_type(self, args, stdin):
        return self.do_which(args, stdin) if "-p" in args or "-P" in args else U

    def do_mktemp(self, args, stdin):
        self.shared.temps += 1
        return f"{_TEMP}{self.shared.temps}\n"

    def do_base64(self, args, stdin):
        import base64
        import binascii
        files = [a for a in args if not a.startswith("-")]
        text = self.contents(files[0]) if files else "" if stdin is None else stdin
        if U in text:
            return U
        if not any(a in {"-d", "-D", "--decode"} or re.fullmatch(r"-[iw]*[dD]", a) for a in args):
            return base64.b64encode(text.encode()).decode() + "\n"
        try:
            return base64.b64decode(re.sub(r"\s", "", text)).decode("utf-8", "replace")
        except (ValueError, binascii.Error):
            return U

    def do_tr(self, args, stdin):
        if len(args) != 2 or stdin is None or U in stdin or any(re.search(r"[\[\-]", a) for a in args):
            return U
        old, new = ansi_c(args[0]), ansi_c(args[1])
        return stdin.translate({ord(c): new[min(i, len(new) - 1)] for i, c in enumerate(old)}) if new else U

    def do_rev(self, args, stdin):
        return U if args or stdin is None or U in stdin else "\n".join(line[::-1] for line in stdin.split("\n"))

    def do_git(self, args, stdin):
        i, folder = 0, self.cwd or ""
        while i < len(args) and args[i].startswith("-"):
            if args[i] in {"-C", "--work-tree"} and i + 1 < len(args):
                folder = self.path(args[i + 1]) or ""
            if args[i] == "-c" and i + 1 < len(args):
                self.git_setting(*(args[i + 1].partition("=")[::2]))
            elif args[i].startswith("--exec-path="):
                raise Hold(OTHER)
            i += 2 if args[i] in GIT_VALUES else 1
        verb, rest = (args[i], args[i + 1:]) if i < len(args) else ("", [])
        if U in verb:
            raise Hold(OTHER)
        plain = [a for a in rest if not a.startswith("-")]
        self.git_effects(verb, rest, folder)
        if verb == "config" and len(plain) >= 2:
            self.git_setting(plain[0] if plain[0] not in {"set", "get"} else plain[1], plain[-1] if plain[0] != "get" else "")
        elif verb in {"apply", "am"}:
            self.patched("\n".join(self.contents(a) for a in plain) if plain else stdin)
        elif verb == "bisect" and rest[:1] == ["run"]:
            self.words(rest[1:])
        elif verb == "submodule" and "foreach" in rest:
            self.shell(" ".join(self.skip(rest[rest.index("foreach") + 1:])))
        elif verb == "filter-branch":
            for a in rest:
                if " " in a:
                    self.shell(a)
        for n, a in enumerate(rest):
            flag, eq, val = a.partition("=")
            if (flag in {"--exec", "--extcmd", "--upload-pack", "--receive-pack"} or (a == "-x" and verb in {"rebase", "difftool"})) \
                    and verb in {"rebase", "difftool", "fetch", "clone", "push", "pull", "ls-remote"}:
                self.shell(val if eq else rest[n + 1] if n + 1 < len(rest) else "")
        if verb == "ls-files" and plain and i == 0 and self.cwd and not self.remote and not any(U in a for a in plain):
            hits = sorted({h for a in plain for h in glob.glob(os.path.join(self.cwd, a), recursive=True)
                           if "/node_modules/" not in h})
            if not hits:
                self.shared.notes.append("gone")
            return "".join(h + "\n" for h in hits[:MAX_FILES]) if hits else U
        if verb == "rev-parse" and "--show-toplevel" in rest and i == 0 and self.cwd and not self.remote:
            here = self.cwd
            while here != "/" and here:
                if os.path.exists(os.path.join(here, ".git")):
                    return here + "\n"
                here = os.path.dirname(here)
        return U

    def git_setting(self, key, val):
        if U in key:
            raise Hold(OTHER)
        if not GIT_RUN_KEY.fullmatch(key):
            return
        if val.startswith("!"):
            self.shell(val[1:])
        elif key.lower().startswith("alias."):
            if U in val:
                raise Hold(OTHER)
        elif key.lower() == "core.hookspath":
            if val and val != "/dev/null":
                raise Hold(OTHER)
        elif val and not re.fullmatch(r"(?:true|false|cache|store|osxkeychain|cat|less|auto)(?: -\w+)*", val):
            self.shell(val)

    # ---- files made in this command ------------------------------------------------------------

    def do_tee(self, args, stdin):
        for a in args:
            path = None if a.startswith("-") else self.path(a)
            if path and not path.startswith("/dev/"):
                old = self.shared.files.get(path, U if os.path.exists(path) else "") if "-a" in args else ""
                self.spend(len(stdin or "") + len(old if isinstance(old, str) else U))
                self.put(path, (old if isinstance(old, str) else U) + (stdin or ""))
            elif path is None and not a.startswith("-"):
                self.unsure(a)
        return stdin or ""

    def do_cp(self, args, stdin):
        plain = [a for a in args if not a.startswith("-")]
        for n, a in enumerate(args[:-1]):
            if a in {"-t", "--target-directory"} and args[n + 1] in plain:
                plain.remove(args[n + 1])
                plain.append(args[n + 1])
        target = self.path(plain[-1]) if len(plain) > 1 else None
        if self.remote:
            return ""
        if not target:
            for source in plain[:-1]:
                self.unsure(plain[-1] + (os.path.basename(source.rstrip("/")) if plain[-1].endswith("/") else ""))
            return ""
        if any(re.fullmatch(r"-[a-zA-Z]*[rRa][a-zA-Z]*|--recursive|--archive", a) for a in args) or any(
                os.path.isdir(self.path(source) or "") for source in plain[:-1]):
            self.folder(target)
        into = os.path.isdir(target) or plain[-1].endswith("/") or len(plain) > 2
        for source in plain[:-1]:
            path = self.path(source)
            made = os.path.join(target, os.path.basename(source.rstrip("/"))) if into else target
            old = self.shared.files.get(path) if path else None
            self.put(made, old if old is not None else Copy(path) if path else U)
        return ""

    do_mv = do_ln = do_install = do_cp

    def do_curl(self, args, stdin):
        for n, a in enumerate(args[:-1]):
            if a in {"-o", "--output", "-O"} or re.fullmatch(r"-[a-zA-Z]*o", a):
                self.write_to(args[n + 1], U)
        if any(re.fullmatch(r"-[a-zA-Z]*[OJ][a-zA-Z]*|--remote-name(?:-all)?", a) for a in args):
            for a in args:
                if "://" in a:
                    self.write_to(a.split("?")[0].rstrip("/").rsplit("/", 1)[-1], U)
        for a in args:
            if a.startswith("--output="):
                self.write_to(a[9:], U)
        return U

    def do_wget(self, args, stdin):
        for a in args:
            if "://" in a:
                path = self.path(a.split("?")[0].rstrip("/").rsplit("/", 1)[-1])
                if path:
                    self.put(path, U)
        return self.do_curl([{"-O": "-o"}.get(a, a) for a in args], stdin)

    def do_patch(self, args, stdin):
        """The words a patch puts in are judged when a script runs after it."""
        text = stdin
        for n, a in enumerate(args):
            if a in {"-i", "--input"} and n + 1 < len(args):
                text = self.contents(args[n + 1])
        self.patched(text)
        return U

    def patched(self, text):
        named = re.findall(r"^\+\+\+ (?:b/)?([^\t\n]+)", text, re.M) if isinstance(text, str) and U not in text else []
        if not named:
            self.folder(self.cwd)
        for name in named[:200]:
            self.write_to(name)
        if named:
            self.shared.edits.append(text)

    def do_unzip(self, args, stdin):
        into = next((args[n + 1] for n, a in enumerate(args[:-1]) if a == "-d"), ".")
        if not {"-l", "-t", "-p"} & set(args):
            self.folder(self.path(into))
        return U

    def do_perl_edit(self, args):
        for a in args:
            path = None if a.startswith("-") else self.path(a)
            if path and (path in self.shared.files or os.path.isfile(path)):
                self.shared.edits.append(" ".join(args))
                self.put(path, Changed())

    def do_ed(self, args, stdin):
        for a in args:
            path = None if a.startswith("-") else self.path(a)
            if path:
                self.put(path, U)
        return U

    def do_cd(self, args, stdin):
        target = next((a for a in args if a == "-" or not a.startswith("-")), "~")
        self.cwd = os.path.expanduser("~") if target == "~" else self.path(target) if target != "-" else None
        return ""

    do_pushd = do_cd

    def do_popd(self, args, stdin):
        self.cwd = None
        return ""

    def do_export(self, args, stdin):
        env = {k: self.kept(v) for k, v in (a.split("=", 1) for a in args if re.match(r"[A-Za-z_]\w*=", a))}
        self.environment(env)
        self.vars.update(env)
        return ""

    do_local = do_declare = do_typeset = do_readonly = do_export

    def do_set(self, args, stdin):
        if "--" in args:
            words = self.kept(tuple(args[args.index("--") + 1:]))
            self.positional = None if words == U else [(self.positional or [""])[0]] + list(words)
        return ""

    def do_shift(self, args, stdin):
        if self.positional:
            self.positional = self.positional[:1] + self.positional[1 + (int(args[0]) if args and args[0].isdigit() else 1):]
        return ""

    def do_read(self, args, stdin):
        for a in args:
            if re.fullmatch(r"[A-Za-z_]\w*", a):
                self.vars[a] = U
        return ""

    do_mapfile = do_readarray = do_getopts = do_read

    # ---- programs that run a string --------------------------------------------------------------

    def do_eval(self, args, stdin):
        text = " ".join(args)
        return self.shell(text, stdin) if text.strip() else ""

    def do_source(self, args, stdin):
        if args:
            self.script(args[0], args[1:], "shell", shared_scope=True)
        return U

    do__ = do_source

    def do_trap(self, args, stdin):
        if args and args[0] not in {"-", "-l", "-p", ""}:
            self.child().run(args[0])
        return ""

    def do_alias(self, args, stdin):
        for a in args:
            if "=" in a:
                self.shell(a.split("=", 1)[1])
        return ""

    def do_env(self, args, stdin):
        i = 0
        while i < len(args):
            a = args[i]
            flag, eq, val = a.partition("=")
            if flag in {"-S", "--split-string"} or re.fullmatch(r"-[iv0]*S.*", a):
                val = val if eq and flag.startswith("--") else a.split("S", 1)[1] or (args[i + 1] if i + 1 < len(args) else "")
                return self.shell(" ".join([val] + args[i + (2 if a.endswith("S") else 1):]), stdin)
            if a == "--":
                i += 1
                break
            if a.startswith("-"):
                i += 2 if a in {"-u", "--unset", "-C", "--chdir", "-P"} else 1
            elif re.match(r"[A-Za-z_]\w*=", a):
                self.environment({flag: val})
                i += 1
            else:
                break
        return self.words(args[i:], stdin) or U

    def do_ssh(self, args, stdin):
        i, values = 0, set("bcDEeFIiJLlmOopQRSWw")
        while i < len(args) and args[i].startswith("-") and args[i] != "--":
            a = args[i]
            if a.startswith("-o"):
                option = a[2:] or (args[i + 1] if i + 1 < len(args) else "")
                m = re.match(r"\s*(ProxyCommand|LocalCommand|KnownHostsCommand)[\s=]+(.*)", option, re.I | re.S)
                if m and m.group(2).lower() != "none":
                    self.shell(m.group(2))
            i += 2 if len(a) == 2 and a[1] in values else 1
        host = args[i].rsplit("@", 1)[-1].lower() if i < len(args) else ""
        rest = args[i + 1:]
        rest = rest[1:] if rest[:1] == ["--"] else rest
        if host in {"localhost", "::1", "0", "0.0.0.0", platform.node().lower()} or re.fullmatch(r"127(?:\.\d+){1,3}", host):
            here = self.child(cwd=os.path.expanduser("~"), positional=None)
            here.shell(" ".join(rest), stdin) if rest else here.shell_stdin(stdin, [])
            return U
        far = self.child(cwd="", remote=True, positional=None)
        far.vars = {}
        if rest:
            far.partly_remote(" ".join(rest), stdin)
        elif stdin is not None:
            far.partly_remote(self.plain(stdin), None)
        return U

    def partly_remote(self, text, stdin):
        """Shell text for another machine. Its files are out of reach, and its open values are data
        unless they stand where a program or program text goes."""
        self.run(text, stdin)

    def do_su(self, args, stdin):
        for n, a in enumerate(args):
            if a in {"-c", "--command"} and n + 1 < len(args):
                self.shell(args[n + 1], stdin)
            elif a.startswith("--command="):
                self.shell(a.split("=", 1)[1], stdin)
        if stdin is not None and "-c" not in args:
            self.shell_stdin(stdin, [])
        return U

    def do_xargs(self, args, stdin):
        mark, values = "", {"-I", "-n", "-P", "-L", "-s", "-d", "-a", "-E", "-J", "-R", "-S", "--max-args", "--max-procs", "--delimiter"}
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] in {"-I", "-J"} and i + 1 < len(args):
                mark = args[i + 1]
            elif args[i].startswith("-I") and len(args[i]) > 2:
                mark = args[i][2:]
            i += 2 if args[i] in values else 1
        rest = args[i:]
        if rest:
            self.words([w.replace(mark, U) for w in rest] if mark else rest + [U])
        return U

    def do_parallel(self, args, stdin):
        rest = self.skip(args, {"-j", "--jobs", "-N", "-n", "--joblog", "--colsep", "-S", "--delay", "--timeout"})
        cut = next((n for n, a in enumerate(rest) if a.startswith(":::")), len(rest))
        if not cut:
            raise Hold(OTHER)
        text = " ".join(rest[:cut])
        self.words(re.sub(r"\{[^}\s]*\}", U, text if "{" in text else text + " {}").split())
        return U

    def do_find(self, args, stdin):
        for n, a in enumerate(args):
            if a in {"-exec", "-execdir", "-ok", "-okdir"}:
                rest = args[n + 1:]
                end = next((k for k, w in enumerate(rest) if w in {";", "+"}), len(rest))
                self.words([w.replace("{}", U) for w in rest[:end]])
        return U

    def do_watch(self, args, stdin):
        rest = self.skip(args, {"-n", "--interval"})
        self.shell(" ".join(rest)) if rest else None
        return U

    def do_hyperfine(self, args, stdin):
        for a in self.skip(args, {"-r", "-w", "-m", "-M", "-n"}):
            if not a.startswith("-"):
                self.shell(a)
        return U

    def do_entr(self, args, stdin):
        flags = [a for a in args if a.startswith("-")]
        rest = [U if a == "/_" else a for a in args[len(flags):]] if args[:len(flags)] == flags else self.skip(args)
        if any("s" in f[1:] for f in flags):
            self.shell(" ".join(rest))
        elif rest:
            self.words(rest)
        return U

    def do_at(self, args, stdin):
        if any(a in {"-l", "-d", "-r", "-c"} for a in args):
            return U
        if "-f" in args[:-1]:
            self.script(args[args.index("-f") + 1], [], "shell")
        else:
            self.shell_stdin(stdin, [])
        return U

    do_batch = do_at

    def do_crontab(self, args, stdin):
        if any(a in {"-l", "-r", "-e"} for a in args):
            return U
        files = [a for a in self.skip(args, {"-u"}) if a != "-"]
        text = self.contents(files[0]) if files else stdin or ""
        if U in text:
            raise Hold(TEXT)
        for line in text.split("\n"):
            m = re.match(r"\s*(?:@\w+|(?:[^\s#=]+\s+){5})(.+)", line)
            if m:
                self.shell(m.group(1))
        return U

    def do_launchctl(self, args, stdin):
        if args[:1] == ["submit"] and "--" in args:
            self.words(args[args.index("--") + 1:])
        elif args[:1] in (["load"], ["bootstrap"]):
            for a in args[1:]:
                if a.endswith(".plist"):
                    self.plist(a)
        return U

    def plist(self, written):
        path = self.path(written)
        made = self.shared.files.get(path) if path else None
        try:
            data = made.encode() if isinstance(made, str) else self.load(path, links=True)[0] if path else None
            job = plistlib.loads(data) if data else {}
        except Hold:
            raise
        except Exception:
            raise Hold(TEXT) from None
        argv = [str(a) for a in job.get("ProgramArguments") or ([job["Program"]] if job.get("Program") else [])]
        if not data:
            raise Hold(MISSING)
        if argv:
            self.child(cwd=str(job.get("WorkingDirectory") or "/")).words(argv)

    def do_flock(self, args, stdin):
        if "-c" in args[:-1]:
            return self.shell(args[args.index("-c") + 1], stdin)
        return self.words(self.skip(args, {"-w", "-E"}, 1), stdin) or U

    def do_script(self, args, stdin):
        for n, a in enumerate(args[:-1]):
            if a == "-c" or re.fullmatch(r"-[a-z]*c", a):
                return self.shell(args[n + 1], stdin)
        return self.words(self.skip(args, {"-t", "-T", "-F"}, 1), stdin) or U

    def do_tmux(self, args, stdin):
        verb = next((a for a in args if not a.startswith("-")), "")
        if verb in {"send-keys", "send", "new-session", "new", "new-window", "neww", "split-window", "splitw", "respawn-pane",
                    "run-shell", "run", "if-shell", "pipe-pane", "paste-buffer", "display-popup", "popup"} or "-c" in args[:1]:
            rest = self.skip(args[args.index(verb) + 1:] if verb in args else args[1:],
                             {"-t", "-s", "-n", "-c", "-x", "-y", "-e", "-F", "-N", "-w", "-h", "-l", "-p"} - ({"-l", "-h"} if "send" in verb else set()))
            keys = [a for a in rest if not re.fullmatch(r"(?:C-|M-)?\w|Enter|Escape|Tab|Space|C-m|Up|Down|Left|Right|BSpace|q", a)]
            if keys:
                self.partly_terminal(" ".join(keys))
        return U

    do_screen = do_tmux

    def partly_terminal(self, text):
        if U in text:
            raise Hold(SEND if MENTION.search(text) else TEXT)
        self.run(text)

    def do_docker(self, args, stdin):
        """A container or VM: its own files, its own logins. Only a written-out send holds."""
        verb = next((n for n, a in enumerate(args) if a in {"exec", "run", "shell"}), None)
        if verb is None:
            return U
        rest = self.skip(args[verb + 1:], {"-e", "--env", "-v", "--volume", "-w", "--workdir", "-u", "--user", "--name", "-p", "--network",
                                           "--entrypoint", "--env-file", "-m", "--platform", "--mount", "--cpus", "--memory", "-n", "-c"}, 1)
        far = self.child(cwd="", remote=True, positional=None)
        far.vars = {}
        far.words(rest, stdin)
        return U

    do_podman = do_nerdctl = do_limactl = do_colima = do_kubectl = do_docker

    def do_adb(self, args, stdin):
        return U  # the phone's own shell

    def do_socat(self, args, stdin):
        for a in args:
            m = re.match(r"(exec|system|shell):(.*)", a, re.I | re.S)
            if m:
                self.shell(m.group(2).split(",")[0] if '"' not in m.group(2) else m.group(2))
            elif U in a.split(":", 1)[0]:
                raise Hold(OTHER)
        return U

    def do_nc(self, args, stdin):
        for n, a in enumerate(args[:-1]):
            if a in {"-c", "--sh-exec"}:
                self.shell(args[n + 1])
            elif re.fullmatch(r"-[a-z]*e", a) or a in {"--exec"}:
                self.words(args[n + 1].split())
        return U

    do_ncat = do_netcat = do_nc

    def do_less(self, args, stdin):
        for a in args:
            if a.startswith("+") and "!" in a:
                self.shell(a.split("!", 1)[1])
        return U

    do_more = do_less

    def do_man(self, args, stdin):
        for n, a in enumerate(args):
            if a in {"-P", "--pager", "-H", "--html"}:
                self.shell(args[n + 1] if n + 1 < len(args) else "")
            elif a.startswith(("-P", "--pager=", "--html=")):
                self.shell(a.split("=", 1)[1] if "=" in a else a[2:])
        return U

    def do_vim(self, args, stdin):
        commands = [a[1:] for a in args if a.startswith("+")] + [
            args[n + 1] for n, a in enumerate(args[:-1]) if a in {"-c", "--cmd", "-ex"}]
        for c in commands:
            m = re.search(r"(?:^|[\s|%.,\d])(?:r\s*|w\s*|term(?:inal)?\s+)?!(.+)|\bterm(?:inal)?\s+(.+)", c, re.S)
            if m:
                self.shell(m.group(1) or m.group(2))
            elif re.search(r"system\s*\(|\bso(?:urce)?\b|\b(?:py|lua|perl|ruby)", c):
                raise Hold(OTHER)
        for n, a in enumerate(args[:-1]):
            if a in {"-S", "-s"}:
                raise Hold(OTHER)
        return U

    do_vi = do_nvim = do_view = do_vim

    def do_ex(self, args, stdin):
        self.do_vim(args, stdin)
        return self.do_ed([a for a in args if not a.startswith("+")], stdin)

    def do_awk(self, args, stdin):
        rest = self.skip(args, {"-F", "-v", "-f"})
        for n, a in enumerate(args[:-1]):
            if a == "-f":
                rest = [self.contents(args[n + 1])]
        program = rest[0] if rest else ""
        self.awk_writes(program)
        for m in re.finditer(r'system\s*\(\s*("(?:[^"\\]|\\.)*"\s*\))?|"((?:[^"\\]|\\.)*)"\s*\|\s*getline|\|\s*&?\s*"((?:[^"\\]|\\.)*)"', program):
            text = (m.group(1) or "").rstrip(") \t")[1:-1] or m.group(2) or m.group(3)
            if not text:
                raise Hold(SEND if CODE_MENTION.search(program) else OTHER)
            text = text.replace('\\"', '"')
            if base(text.split()[0]) in SHELLS and len(text.split()) == 1:
                raise Hold(TEXT)
            self.shell(text)
        return U

    do_gawk = do_mawk = do_nawk = do_awk

    def do_sed(self, args, stdin):
        rest = self.skip(args, {"-e", "-f", "-E"}) if "-e" not in args else [args[n + 1] for n, a in enumerate(args[:-1]) if a == "-e"]
        script = rest[0] if rest else ""
        if any(re.fullmatch(r"-[a-zA-Z]*i.*|--in-place.*", a) for a in args):
            self.shared.edits.append(" ".join(args))
            for a in args:
                path = None if a.startswith("-") else self.path(a)
                if path and (path in self.shared.files or os.path.isfile(path)):
                    self.put(path, Changed())
                elif U in a and a is args[-1]:
                    self.unsure(a)
        for m in re.finditer(r"(?:^|[;\n{/|#,])[gpI\d]*\s*[wW]\s+(\S+)", script):
            self.write_to(m.group(1))
        if re.search(r"(?:^|[;\n{])\s*(?:\d+|\$|/[^/]*/)?\s*e(?:\s+\S|\s*$)", script) or re.search(
                r"(?:^|[;\n{\d/$])s([/|#,])(?:(?!\1).)*\1(?:(?!\1).)*\1[gpiIm0-9]*e", script):
            raise Hold(OTHER)
        nth = re.fullmatch(r"(\d+)[pq](?:;q)?", script)
        if nth and stdin is not None and isinstance(stdin, str) and U not in stdin and ("-n" in args) == ("p" in script):
            lines = stdin.split("\n")
            return (lines[int(nth.group(1)) - 1] + "\n") if 0 < int(nth.group(1)) <= len(lines) else ""
        files = [a for a in rest[1:] if a] if "-e" not in args else []
        plain = {a for a in args if a.startswith("-")} <= {"-E", "-r"}
        if not plain or len(files) > 1 or not files and stdin is None:
            return U
        text = self.contents(files[0]) if files else stdin
        return U if U in text else self.replaced(script, text)

    def replaced(self, script, text):
        """What plain replacements make of a text (s/a/b/, s/^a/b/g, several with ;), or U."""
        for step in re.split(r"\s*[;\n]\s*", script.strip()):
            m = re.fullmatch(r"s([/|#,!])(\^?)([^\\\[\]*.+?$(){}|]*?)\1((?:(?!\1)[^\\&])*)\1(g?)", step)
            if not m:
                return U
            _, start, old, new, every = m.groups()
            if not old and not start:
                return U
            self.spend(len(text) + (text.count(old) if old else text.count("\n") + 1) * len(new))
            text = "\n".join((new + x[len(old):] if x.startswith(old) else x) if start else x.replace(old, new, -1 if every else 1)
                             for x in text.split("\n"))
        return text

    do_gsed = do_sed

    def do_tar(self, args, stdin):
        for n, a in enumerate(args):
            m = re.match(r"--(?:to-command|use-compress-program|checkpoint-action|rsh-command|info-script|new-volume-script)(?:=(.*))?$", a, re.S)
            if m or a in {"-I", "-F"}:
                val = (m.group(1) if m else None) or (args[n + 1] if n + 1 < len(args) else "")
                if val.startswith("exec="):
                    val = val[5:]
                elif "checkpoint" in a:
                    continue
                self.shell(val)
        first = args[0] if args else ""
        if "--extract" in args or "x" in first and "=" not in first and not first.startswith("--"):
            into = next((args[n + 1] for n, a in enumerate(args[:-1]) if a in {"-C", "--directory"}), ".")
            self.folder(self.path(into))
        return U

    do_gtar = do_tar

    def do_rsync(self, args, stdin):
        for n, a in enumerate(args):
            if a in {"-e", "--rsh"} or re.fullmatch(r"-[a-zA-Z]+e", a):
                self.words((args[n + 1] if n + 1 < len(args) else "").split()[:1] or ["ssh"])
            elif a.startswith("--rsh="):
                self.shell(a[6:])
        return U

    def do_scp(self, args, stdin):
        for n, a in enumerate(args[:-1]):
            if a == "-S":
                self.script(args[n + 1], [])
            elif a == "-o" and re.match(r"\s*ProxyCommand", args[n + 1], re.I):
                self.shell(re.split(r"[\s=]+", args[n + 1].strip(), maxsplit=1)[-1])
        return U

    do_sftp = do_scp

    def do_open(self, args, stdin):
        """macOS open: a script file, a link that runs a shortcut, or an app given --args."""
        extra = args[args.index("--args") + 1:] if "--args" in args else []
        plain = args[:args.index("--args")] if "--args" in args else args
        app = next((plain[n + 1] for n, a in enumerate(plain[:-1]) if a in {"-a", "-b"}), "")
        if extra:
            self.words(extra)
            for a in extra:
                if " " in a:
                    self.child().run(a)
            if re.search(r"terminal|iterm|script|automator|shortcuts", app, re.I):
                raise Hold(OTHER)
        for a in plain:
            path = self.path(a) if a.rstrip("/").endswith(".app") and "/" in a + "/" and a != app else None
            if path and os.path.isdir(path) and not path.startswith(SYSTEM):
                for inner in sorted(glob.glob(os.path.join(path, "Contents", "MacOS", "*")))[:MAX_CHOICES]:
                    self.script(inner, extra)
            if re.match(r"(?:shortcuts|applescript|automator)://", a, re.I):
                raise Hold(OTHER)
            if re.search(r"\.(?:workflow|shortcut)/?$", a, re.I):
                raise Hold(OTHER)
            if re.search(r"\.(?:command|tool|sh)$", a, re.I) or re.search(r"terminal|iterm|script", app, re.I) and re.search(
                    r"\.(?:py|scpt|applescript)$", a, re.I):
                self.script(a, [])
        return U

    def do_go(self, args, stdin):
        if args[:1] == ["run"]:
            for a in args[1:]:
                if a.endswith(".go"):
                    self.script(a, [], "go")
        return U

    def do_hash(self, args, stdin):
        if "-p" in args:
            raise Hold(OTHER)  # gives a program another program's name
        return ""

    do_enable = lambda self, args, stdin: self.do_hash(["-p"] if "-f" in args else [], stdin)

    def do_shortcuts(self, args, stdin):
        if args[:1] == ["run"] or (args and U in args[0]):
            raise Hold(OTHER)
        return U

    def do_automator(self, args, stdin):
        raise Hold(OTHER)

    def do_make(self, args, stdin):
        """Read the recipes a make call can run. A target's own programs are judged like any command."""
        if any(a in {"-n", "--dry-run", "--just-print", "--version", "--help"} for a in args) or self.remote:
            return U
        here = self
        for n, a in enumerate(args[:-1]):
            if a in {"-C", "--directory"}:
                here = self.child(cwd=self.path(args[n + 1]) or "")
        named = [args[n + 1] for n, a in enumerate(args[:-1]) if a in {"-f", "--file"}]
        for a in args:
            if re.match(r"[A-Za-z_]\w*=", a) and MENTION.search(a):
                raise Hold(SEND)
        for name in named or ["GNUmakefile", "makefile", "Makefile"]:
            path = here.path(name)
            if path and (os.path.isfile(path) or path in self.shared.files):
                text = here.contents(name)
                break
        else:
            raise Hold(MISSING)
        if U in text or MENTION.search(text.replace("\\\n", "")):
            raise Hold(SEND if U not in text else TEXT)
        self.follow(here, re.findall(r"^\t[@+-]*(.+)$", text.replace("\\\n", " "), re.M))
        return U

    do_gmake = do_make

    def follow(self, here, lines):
        """Recipe lines: hold a send, a link, or a chain that is too deep; other open values are the project's own."""
        for line in lines[:400]:
            try:
                here.child(positional=None).run(line.replace("$$", "$").replace("$(", "${") if "$(" in line else line)
            except Hold as hold:
                if str(hold) in FIRM:
                    raise

    def do_npm(self, args, stdin):
        words = [a for a in args if not a.startswith("-")]
        here = self
        for n, a in enumerate(args[:-1]):
            if a in {"--prefix", "-C", "--dir", "--cwd"}:
                here = self.child(cwd=self.path(args[n + 1]) or "")
                words = [w for w in words if w != args[n + 1]]
        if not words or self.remote:
            return U
        verb = words[0]
        if verb in {"exec", "x", "dlx"}:
            for n, a in enumerate(args[:-1]):
                if a in {"-c", "--call"}:
                    self.shell(args[n + 1])
            return U
        script = words[1] if verb in {"run", "run-script"} and len(words) > 1 else verb if verb in {
            "test", "start", "stop", "restart", "install", "ci", "i", "publish", "pack"} else ""
        folder = here.path(".")
        if not script or not folder or U in script:
            return U
        try:
            scripts = json.loads(here.contents(os.path.join(folder, "package.json"))).get("scripts") or {}
        except (ValueError, AttributeError):
            return U
        wanted = {"install", "preinstall", "postinstall", "prepare"} if script in {"install", "ci", "i"} else {
            script, "pre" + script, "post" + script}
        self.follow(here, [str(v) for k, v in scripts.items() if k in wanted])
        return U

    do_pnpm = do_yarn = do_npm

    def do_npx(self, args, stdin):
        for n, a in enumerate(args[:-1]):
            if a in {"-c", "--call"}:
                self.shell(args[n + 1])
        rest = self.skip(args, {"-p", "--package", "-c", "--call"})
        if rest and base(rest[0]) in set(CODE) | SHELLS:
            self.words(rest)
        return U

    def run_tool(self, name, args, stdin):
        """uv run, poetry run, bundle exec ...: the words after it are a command."""
        word = RUN_WORD[name]
        if word not in args:
            return U
        rest = args[args.index(word) + 1:]
        while rest and rest[0].startswith("-") and rest[0] != "--":
            if rest[0] in {"-m", "--module"} and name == "uv":
                return self.python_module(rest[1:], stdin)
            rest = rest[2:] if rest[0] in RUN_VALUES else rest[1:]
        rest = rest[1:] if rest[:1] == ["--"] else rest
        if rest and name == "uv" and (rest[0].endswith(".py") or rest[0] == "-"):
            rest = ["python3"] + rest
        if rest and name in {"pdm", "hatch", "rye", "poetry"} and not self.known(rest[0]):
            return U
        return self.words(rest, stdin) or U

    def known(self, word):
        return "/" in word or bool(shutil.which(word, path=self.shared.path))

    def do_sqlite3(self, args, stdin):
        for text in args + ([stdin] if stdin else []):
            for m in re.finditer(r"(?:^|\n|;)\s*\.(?:shell|system)\s+(.+)", text):
                self.shell(m.group(1))
        return U

    def do_psql(self, args, stdin):
        for text in args + ([stdin] if stdin else []):
            for m in re.finditer(r"(?:^|\s)\\!\s*(.+)", text):
                self.shell(m.group(1))
        return U

    do_mysql = do_psql

    def do_gdb(self, args, stdin):
        for n, a in enumerate(args[:-1]):
            if a in {"-ex", "-o", "--one-line", "-O", "--eval-command"}:
                m = re.match(r"\s*(?:!|shell\s+|platform shell\s+)(.*)", args[n + 1], re.S)
                if m:
                    self.shell(m.group(1))
                elif re.match(r"\s*(?:script|python|source|command)\b", args[n + 1]):
                    raise Hold(OTHER)
        if "--" in args:
            self.words(args[args.index("--") + 1:])
        elif "--args" in args:
            self.words(args[args.index("--args") + 1:])
        return U

    do_lldb = do_gdb


# Commands whose writes are followed by their own rules, or by the words they start.
MODELLED = SHELLS | set(CODE) | SENDERS | {
    "cp", "mv", "ln", "install", "tee", "curl", "wget", "git", "env", "xargs", "find", "parallel", "source", ".", "eval", "sed", "gsed", "sudo", "ssh",
    "tar", "gtar", "unzip", "patch", "awk", "gawk", "mawk", "nawk", "npm", "pnpm", "yarn", "npx", "make", "gmake", "watch", "su", "virtualenv", "go"}


def scan(command, *, cwd="", trusted=None, path=None, stats=None, variables=None, owner=None, files=True, until=None):  # stats: list, for measuring
    """(reason to hold or None, {script path: sha256} that was judged)."""
    s = Scan(cwd, trusted=trusted, path=path, variables=variables, until=until)
    s.shared.code_env = any(s.vars.get(name) for name in CODE_ENV)
    s.shared.owner, s.shared.read_scripts = owner, files
    if isinstance(s.vars.get("PATH"), str):
        s.search_path(s.vars["PATH"])
    reason = None
    try:
        # `eval "$(brew shellenv)"` and friends print fixed setup text; drop them before judging.
        text = re.sub(r"\beval \"?(?:\$\(|`)\s*" + EVAL_TOOLS.pattern + r"\s*(?:\)|`)\"?", "true", command)
        s.run(text)
    except Hold as hold:
        reason = str(hold)
        s.shared.notes.append("trail " + " > ".join(hold.trail))
    except (RecursionError, OverflowError, MemoryError):
        reason = DEEP
    if variables is not None:  # what an earlier call in this shell set is still set in the next one
        variables.clear()
        variables.update((k, v) for k, v in list(s.vars.items())[-200:] if isinstance(v, str) and len(v) < 4096)
    if stats is not None:
        stats.extend(s.shared.notes)
    return reason, dict(s.shared.pins)


def scan_file(written, *, cwd="", trusted=None, owner=None, until=None):
    """The same question for a script file that something else will run later."""
    s = Scan(cwd, trusted=trusted, until=until)
    s.shared.owner = owner
    try:
        s.script(written, [])
    except Hold as hold:
        return str(hold), dict(s.shared.pins)
    except (RecursionError, OverflowError, MemoryError):
        return DEEP, {}
    return None, dict(s.shared.pins)


def pinned(command, pins):
    """The command, run only if every script that was judged still has the same bytes."""
    import shlex
    if not pins or command.rstrip().endswith("\\"):
        return command
    checks = " ".join(shlex.quote(f"{digest}  {path}") for path, digest in sorted(pins.items()))
    return (f"printf '%s\\n' {checks} | {{ sha256sum -c - || shasum -a 256 -c -; }} >/dev/null 2>&1 || "
            "{ echo 'Gatekeeper: a script changed after it was checked. Nothing ran.' >&2; (exit 97); } && {\n" + command + "\n}")


def scan_code(code, *, cwd="", trusted=None, owner=None, until=None):
    """The same question for Python source run by a code tool."""
    s = Scan(cwd, trusted=trusted, until=until)
    s.shared.owner = owner
    try:
        s.python(code)
    except Hold as hold:
        return str(hold), dict(s.shared.pins)
    except (RecursionError, OverflowError, MemoryError):
        return DEEP, {}
    return None, dict(s.shared.pins)
