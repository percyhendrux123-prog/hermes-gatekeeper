"""Which files can one step of a command change?

A script is read, and its hash checked, before the command starts. A step inside the command that rewrites the
script would come after that check. So every step also says what it may write: a known file, everything in a
folder, or a name the gate can't work out. A script that a step before it (or beside it, in a loop or in the
background) can write is held, with the advice to run that step first, on its own.

An installed program is taken at its name: what it writes is read from its arguments.
"""
import ast
import os
import re

from .shellwords import UNKNOWN as U

# Programs given a script that never change it.
READERS = {
    "cat", "ls", "grep", "egrep", "fgrep", "rg", "ag", "head", "tail", "wc", "file", "stat", "diff", "cmp", "comm", "shasum", "sha256sum",
    "md5", "md5sum", "cksum", "test", "[", "[[", "echo", "printf", "cd", "pushd", "chmod", "chown", "chflags", "touch", "rm", "rmdir", "mkdir",
    "which", "type", "shellcheck", "less", "more", "bat", "man", "open", "code", "sleep", "du", "df", "od", "hexdump", "strings", "nl", "cut", "tr",
    "jq", "basename", "dirname", "realpath", "readlink", "gh", "hermes", "imsg", "gws", "kill", "pkill", "say", "pbcopy", "cloc", "tokei", "pytest",
    "mypy", "pyright", "flake8", "pylint", "pyflakes", "tsc", "bandit", "semgrep", "gitleaks", "codesign", "xattr", "py_compile", "compileall",
    "unittest", "export", "unset", "set", "true", "false", "wait", "ps", "pgrep", "lsof", "date", "devlock", "json.tool", "tokenize", "pip", "pip3",
    "column", "fold", "rev", "seq", "zip", "ssh-add", "launchctl", "crontab", "docker", "wrangler", "netlify", "vercel", "mdls", "hash", "trap", "tee"}
# Programs that write only where their last word says.
LAST = {"rsync", "scp", "ditto", "sftp"}
FOLDERS = {"rsync", "ditto", "cpio", "pax", "7z", "7za", "bsdtar", "jar", "unar"}
# Programs whose words the gate can't read may still be a file they write.
WRITERS = {"dd", "sponge", "truncate", "split", "csplit", "ed", "ex", "vim", "vi", "nvim"} | LAST
GIT_WRITES = {"checkout", "switch", "pull", "merge", "rebase", "reset", "restore", "stash", "cherry-pick", "revert", "clean", "am", "apply",
              "worktree", "submodule", "sparse-checkout", "read-tree", "checkout-index", "mv", "lfs", "subtree", "bisect", "clone"}
GIT_READS = {"stash": {"list", "show", "drop", "clear", "create"}, "worktree": {"list", "remove", "prune"}, "submodule": {"status", "summary"},
             "bisect": {"log", "view"}, "lfs": {"ls-files", "status", "env"}, "sparse-checkout": {"list"}}
CODE_SUFFIX = {".sh", ".command", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua", ".tcl", ".exp", ".go", ".applescript", ".bash", ".zsh"}
# Python: calls whose first argument is a file they write, and calls that write a second argument.
PY_FIRST = {"save", "savefig", "to_csv", "to_json", "to_excel", "to_parquet", "to_html", "to_markdown", "write_image", "imsave", "imwrite", "savez",
            "savetxt"}
PY_SECOND = {"copy", "copy2", "copyfile", "copytree", "move", "copymode", "copystat", "urlretrieve"}
PY_SELF = {"write_text", "write_bytes"}
PY_TARGET = {"rename", "symlink_to", "hardlink_to", "link_to"}
PY_FOLDER = {"extractall", "unpack_archive"}
OTHER_WRITES = re.compile(
    r"\b(?:writeFile|appendFile|outputFile|createWriteStream|copyFile|cp|rename|symlink|link|writeTextFile)(?:Sync)?\s*\(|\bBun\.write\b|"
    r"\bFile\.(?:write|open|new|rename|binwrite|symlink)|\bIO\.(?:write|binwrite)|\bFileUtils\b|\bfile_put_contents\b|\bfopen\b|"
    r"\bopen\s*\(?\s*(?:my\s+)?[$\w]+\s*,\s*[\"'][+>]|\bos\.(?:WriteFile|Create|OpenFile|Rename)\b|\bwriteLines\b|\bio\.open\b|\bopen for access\b|"
    r"\bopen\s+\S+\s+[wa]\b")
JS_LITERAL = re.compile(r"\b(?:writeFile|appendFile|outputFile|createWriteStream|writeTextFile)(?:Sync)?\s*\(\s*([\"'`])([^\"'`$\n]{1,300})\1\s*[,)]")


NAMES = re.compile(r"(?<!from )(?<!import )(?<!require\()(?<!import\()([\"'`])([\w./~-]{1,200}\.\w{1,12})\1")


LISTS = re.compile(r"\b(?:r?glob|globSync|iterdir|listdir|scandir|walk|readdir(?:Sync)?|Dir)\b")


class Changed:
    """A file an earlier step may have rewritten."""


class Writes:
    """The part of a scan that keeps track of what may have changed. Mixed into ``Scan``."""

    def rerun(self, hit):
        """The file is written now. In a loop or beside a background step, a script that ran already runs again."""
        shared = self.shared
        if any(hit(p) for p, looped in shared.ran.items() if shared.background or shared.loops and looped):
            raise self.changed()

    def put(self, path, value):
        """One known file gets this content."""
        self.shared.files[path] = value
        if self.vouch:
            self.shared.own.add(path)
        else:
            self.shared.own.discard(path)
            if path in self.shared.stack:
                raise self.changed()  # a script that rewrites itself while it runs
            self.rerun(lambda p: p == path)

    def folder(self, path):
        """Anything below this folder may have changed."""
        if self.vouch:
            return None
        if not path:
            return self.unsure(U)
        top = os.path.realpath(path).rstrip("/") + "/"
        here = path.rstrip("/") + "/"
        self.shared.rewritten += [here, top]
        self.stale(lambda p: p.startswith((here, top)))
        return self.rerun(lambda p: p.startswith((here, top)))

    def unsure(self, text):
        """A file whose name the gate can't work out in full. The end of the name still rules files out. In program
        code it can be any file the command hands it or the code spells out, or anything at all when code written in
        the command goes through a folder. Code that builds the name out of the reader's sight could as well send by itself; that
        takes the send door."""
        if self.vouch:
            return
        if self.shared.reading and not text.rsplit(U, 1)[-1]:
            code, words, inline = self.shared.reading[-1]
            if inline and LISTS.search(code):
                self.anything()
                return
            names = {m.group(2) for m in NAMES.finditer(code)} | {w for a in words for w in (a, a.partition("=")[2])}
            for name in sorted(names)[:400]:
                path = None if U in name else self.path(name)
                if path and path not in self.shared.stack and (path in self.shared.files or os.path.isfile(path)):
                    self.put(path, Changed())
            return
        tail = text.rsplit(U, 1)[1] if U in text else "/" + os.path.basename(text.rstrip("/"))
        if not tail:
            return self.anything()
        self.shared.loose.add((tail, ""))
        self.stale(lambda p: p.endswith(tail))
        self.rerun(lambda p: p.endswith(tail))

    def anything(self):
        """Any file, except that a script that runs again is not taken to have rewritten itself."""
        author = self.shared.stack[-1] if self.shared.stack else ""
        self.shared.loose.add(("", author))
        self.stale(lambda p: p != author)

    def stale(self, hit):
        for path, value in self.shared.files.items():
            if hit(path) and value is not None:
                self.shared.files[path] = Changed()

    def may_have_changed(self, path, real, installed=False):
        """Can an earlier step have rewritten this file, which is on disk now? An installed program's own script
        only counts as changed when the step names it."""
        return any(p.startswith(top) for top in self.shared.rewritten for p in (path, real)) or any(
            p.endswith(tail) for tail, author in self.shared.loose for p in (path, real) if tail or author != real and not installed)

    def write_to(self, text, value=None):
        """A file named in the command: known, or known only in part."""
        path = self.path(text)
        if path is None:
            self.unsure(text)
        elif not path.startswith("/dev/"):
            self.put(path, Changed() if value is None else value)

    def effects(self, name, args):
        """What a program the gate doesn't model may write, by its arguments."""
        if self.remote or name in READERS or name == "ruff" and not {"format", "--fix"} & set(args):
            return
        words = args[-1:] if name in LAST else args
        for a in words:
            for text in {a, a.partition("=")[2], a[2:] if re.match(r"-[a-zA-Z]", a) else ""}:
                if not text or len(text) > 1024:
                    continue
                if U in text:
                    if name in WRITERS:
                        self.unsure(text)
                    continue
                path = self.path(text)
                if path is None:
                    continue
                if path in self.shared.files or os.path.isfile(path):
                    self.put(path, Changed())
                elif name in FOLDERS and os.path.isdir(path):
                    self.folder(path)

    def git_effects(self, verb, rest, folder):
        """Verbs that put other content in the work tree."""
        plain = [a for a in rest if not a.startswith("-")]
        if verb not in GIT_WRITES or plain[:1] and plain[0] in GIT_READS.get(verb, ()):
            return
        if verb in {"checkout", "switch"} and {"-b", "-B", "-c", "-C", "--create", "--orphan"} & set(rest) and len(plain) < 2:
            return  # a new branch where we are
        if verb == "reset" and not {"--hard", "--merge", "--keep"} & set(rest) or verb == "apply" and {"--check", "--stat"} & set(rest):
            return
        if verb == "clone":
            name = plain[1] if len(plain) > 1 else plain[0].rstrip("/").rsplit("/", 1)[-1] if plain else ""
            into = self.path(os.path.join(folder or "", name[:-4] if name.endswith(".git") else name))
            return self.folder(into) if into else self.unsure(U)
        here = folder
        while here and here != "/" and not os.path.exists(os.path.join(here, ".git")):
            here = os.path.dirname(here)
        self.folder(here if here and here != "/" else folder)

    # ---- what a program's own code writes ----------------------------------------------------------

    def code_writes(self, text, language):
        """Code the gate doesn't parse: a file written out by name, or any file."""
        text = re.sub(r"([\"'`])\s*\+\s*\1", "", text)  # "a" + "b"
        if language == "node":
            names = [m.group(2) for m in JS_LITERAL.finditer(text)]
            for name in names[:50]:
                self.write_to(name)
            if len(names) == len(OTHER_WRITES.findall(text)):
                return
        if OTHER_WRITES.search(text):
            self.unsure(U)

    def python_writes(self, tree):
        called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and id(node) not in called and node.attr in PY_SELF | PY_SECOND - {"copy", "move"}:
                self.unsure(U)  # the writing function itself is handed on
            if isinstance(node, ast.Call):
                self.python_write(node)

    def python_write(self, node):
        func, args = node.func, node.args
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        on = func.value if isinstance(func, ast.Attribute) else None
        owner = on.id if isinstance(on, ast.Name) else ""
        word = {k.arg: k.value for k in node.keywords}

        def arg(n, *names):
            return args[n] if len(args) > n else next((word[k] for k in names if k in word), None)

        def write(target):
            self.write_to(U if target is None else self.constant(target))
        if name == "open":
            first = arg(0, "file", "mode")
            mode = arg(1, "mode")
            if owner == "os":
                flags = {getattr(n, "attr", "") for n in ast.walk(mode)} if mode is not None else set()
                if flags & {"O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC"}:
                    write(first)
                return
            said = self.constant(first) if first is not None else ""
            if on is not None and mode is None and (first is None or re.fullmatch(r"[rwaxbt+]{1,4}", said)):
                first, how = on, said  # Path("x").open("w")
            else:
                how = "" if mode is None else self.constant(mode)
            if U in how or re.search(r"[wax+]", how):
                write(first)
        elif name in PY_SELF and on is not None:
            write(on)
        elif name in PY_TARGET and on is not None and owner != "os" or name == "replace" and on is not None and owner != "os" and len(args) == 1 and not word:
            write(on if name in {"symlink_to", "hardlink_to"} else arg(0, "target"))
        elif owner in {"os", "shutil"} and name in {"rename", "replace", "link", "symlink", "renames"} | PY_SECOND or name in {"copyfile", "copytree", "urlretrieve"}:
            if name in {"copytree", "move"} or owner == "shutil" and args and os.path.isdir(self.path(self.constant(args[-1])) or ""):
                self.folder(self.path(self.constant(args[-1])) if args else None)
            else:
                write(arg(1, "dst", "filename"))
        elif name in PY_FIRST and on is not None and args:
            text = self.constant(args[0])
            if not (U in text and text.strip(U) == "" and name == "save"):  # form.save(commit) is not a file
                write(args[0])
        elif name in PY_FOLDER:
            self.folder(self.path(self.constant(args[-1])) if args else self.cwd)
        elif name == "getattr" and len(args) > 1 and re.search(r"writ|copy|renam", self.constant(args[1])):
            self.unsure(U)

    def awk_writes(self, program):
        for m in re.finditer(r"\bprintf?\b[^;}\n>|]*>{1,2}\s*(?:\"([^\"]*)\"|(\S))", program):
            if m.group(1) is not None:
                self.write_to(m.group(1))
            else:
                self.unsure(U)
