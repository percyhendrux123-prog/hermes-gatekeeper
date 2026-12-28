"""A small quote-aware reader for shell text: words with their expansions kept apart.

``shellscan`` answers "is a send written here?" from flattened words. To answer "what program text
does this command hand to an interpreter?" the reader has to know which parts are literal and which
come from a variable, a substitution or a file. This module only reads; it runs nothing.
"""
import re

UNKNOWN = "\ue000"  # stands for a value the gate cannot read
MAX_TEXT = 200_000
_META = set(" \t\n;&|()<>")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_REDIR = re.compile(r"(\d*)(<<<|<<-|<<|<>|<&|<|>>|>\||>&|>)")
_OPS = re.compile(r"&&|\|\||;;&|;;|;&|\|&|[;&|()]")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v",
         "\\": "\\", "'": "'", '"': '"', "?": "?"}


class Unparsed(ValueError):
    """The text is not complete shell (an open quote or bracket)."""


def ansi_c(text):
    """Decode the escapes of $'...', echo -e and printf."""
    def one(m):
        s = m.group(1)
        if s[0] == "x" and len(s) > 1:
            return chr(int(s[1:], 16))
        if s[0] in "uU" and len(s) > 1:
            code = int(s[1:], 16)
            return chr(code) if code < 0x110000 else UNKNOWN
        if s[0] in "01234567":
            return chr(int(s, 8) & 0xFF)
        return _ANSI.get(s, "\\" + s)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,4}|.)", one, text, flags=re.S)


def _skip_single(text, i):
    end = text.find("'", i + 1)
    if end < 0:
        raise Unparsed("open quote")
    return end + 1


def _skip_double(text, i):
    i += 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        elif c == "$" and text[i + 1:i + 2] == "(":
            i = _match(text, i + 2, ")")
        elif c == "$" and text[i + 1:i + 2] == "{":
            i = _match(text, i + 2, "}")
        else:
            i += 1
    raise Unparsed("open quote")


def _heredoc_word(text, i):
    """(delimiter, was quoted, index after it) for the word after ``<<``."""
    while text[i:i + 1] in {" ", "\t"}:
        i += 1
    out, quoted = [], False
    while i < len(text) and text[i] not in _META:
        c = text[i]
        if c in "'\"":
            end = text.find(c, i + 1)
            if end < 0:
                raise Unparsed("open quote")
            out.append(text[i + 1:end])
            quoted, i = True, end + 1
        elif c == "\\":
            out.append(text[i + 1:i + 2])
            quoted, i = True, i + 2
        else:
            out.append(c)
            i += 1
    return "".join(out), quoted, i


def _heredoc_body(text, i, delim, dash):
    """(body, index after the closing line); an unclosed body runs to the end, as in bash."""
    lines = []
    while i < len(text):
        end = text.find("\n", i)
        line, nxt = (text[i:], len(text)) if end < 0 else (text[i:end], end + 1)
        probe = line.lstrip("\t") if dash else line
        if probe == delim:
            return "".join(lines), nxt
        lines.append((probe if dash else line) + "\n")
        i = nxt
    return "".join(lines), i


def _match(text, i, closer):
    """Index just past the bracket that closes the one opened before ``i``."""
    opener, depth, pending, start = {")": "(", "}": "{"}[closer], 1, [], True
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            start = False
            continue
        if c == "'" and closer == ")":
            i = _skip_single(text, i)
        elif c == '"':
            i = _skip_double(text, i)
        elif c == "#" and start and closer == ")":
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        elif c == "\n" and pending:
            i += 1
            for delim, dash in pending:
                _, i = _heredoc_body(text, i, delim, dash)
            pending, start = [], True
            continue
        elif closer == ")" and text.startswith("<<", i) and not text.startswith("<<<", i):
            dash = text[i + 2:i + 3] == "-"
            delim, _, i = _heredoc_word(text, i + (3 if dash else 2))
            pending.append((delim, dash))
        elif closer == ")" and text.startswith("<<<", i):
            i += 3
        elif c == opener:
            depth += 1
            i += 1
        elif c == closer:
            depth -= 1
            i += 1
            if not depth:
                return i
        else:
            i += 1
        start = c in " \t\n;&|("
    raise Unparsed("open bracket")


def _dollar(text, i, quoted):
    """One expansion starting at ``$``: (part, next index)."""
    nxt = text[i + 1:i + 2]
    if nxt == "(":
        end = _match(text, i + 2, ")")
        inner = text[i + 2:end - 1]
        if inner.startswith("(") and inner.endswith(")"):
            return ("lit", "0", True), end  # $(( arithmetic )) is a number
        return ("sub", inner, quoted), end
    if nxt == "{":
        end = _match(text, i + 2, "}")
        return ("var", text[i + 2:end - 1], quoted), end
    if nxt and nxt in "@*#?$!-0123456789":
        return ("var", nxt, quoted), i + 2
    m = _NAME.match(text, i + 1)
    if m:
        return ("var", m.group(0), quoted), m.end()
    return ("lit", "$", quoted), i + 1


def _backtick(text, i, quoted):
    j = i + 1
    while j < len(text) and text[j] != "`":
        j += 2 if text[j] == "\\" else 1
    if j >= len(text):
        raise Unparsed("open backtick")
    return ("sub", re.sub(r"\\([`\\$])", r"\1", text[i + 1:j]), quoted), j + 1


def dq_parts(text):
    """Parts of double-quoted text or an unquoted heredoc body: only $ and ` expand."""
    parts, lit, i = [], [], 0
    def flush():
        if lit:
            parts.append(("lit", "".join(lit), True))
            lit.clear()
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            n = text[i + 1]
            lit.append("" if n == "\n" else n if n in '$`"\\' else "\\" + n)
            i += 2
        elif c in "$`":
            flush()
            part, i = _dollar(text, i, True) if c == "$" else _backtick(text, i, True)
            parts.append(part)
        else:
            j = i + 1
            while j < len(text) and text[j] not in "\\$`":
                j += 1
            lit.append(text[i:j])
            i = j
    flush()
    return parts


def _word(text, i):
    parts, lit = [], []
    def flush():
        if lit:
            parts.append(("lit", "".join(lit), False))
            lit.clear()
    while i < len(text):
        c = text[i]
        if c in "<>" and text[i + 1:i + 2] == "(" and not parts and not lit:
            end = _match(text, i + 2, ")")
            return [("proc" if c == "<" else "feed", text[i + 2:end - 1], True)], end
        if c == "(" and lit and lit[-1] == "=" and _NAME.match("".join(lit)):
            end = _match(text, i + 1, ")")  # array=( ... )
            flush()
            return parts + [("array", text[i + 1:end - 1], True)], end
        if c in _META:
            break
        if c == "\\":
            if text[i + 1:i + 2] != "\n":
                flush()
                parts.append(("lit", text[i + 1:i + 2], True))
            i += 2
        elif c == "'":
            end = _skip_single(text, i)
            flush()
            parts.append(("lit", text[i + 1:end - 1], True))
            i = end
        elif c == '"':
            end = _skip_double(text, i)
            flush()
            parts.extend(dq_parts(text[i + 1:end - 1]) or [("lit", "", True)])
            i = end
        elif c == "$" and text[i + 1:i + 2] == "'":
            j = i + 2
            while j < len(text) and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            if j >= len(text):
                raise Unparsed("open quote")
            flush()
            parts.append(("lit", ansi_c(text[i + 2:j]), True))
            i = j + 1
        elif c == "$" and text[i + 1:i + 2] == '"':
            i += 1
        elif c in "$`":
            flush()
            part, i = _dollar(text, i, False) if c == "$" else _backtick(text, i, False)
            parts.append(part)
        else:
            lit.append(c)
            i += 1
    flush()
    return parts, i


def lex(text):
    """Tokens: ("op", text), ("word", parts) and ("redir", operator, parts)."""
    if len(text) > MAX_TEXT:
        raise Unparsed("too long")
    out, pending, i, start = [], [], 0, True
    while i < len(text):
        c = text[i]
        if c in " \t\r":
            i += 1
        elif text.startswith("\\\n", i):
            i += 2
        elif c == "\n":
            out.append(("op", "\n"))
            i += 1
            for at, delim, quoted, dash in pending:
                body, i = _heredoc_body(text, i, delim, dash)
                out[at] = ("redir", "<<", [("lit", body, True)] if quoted else dq_parts(body))
            pending, start = [], True
        elif c == "#":
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif start and text.startswith("((", i) and "))" in text[i:]:
            i = text.index("))", i) + 2  # (( arithmetic ))
            out.append(("word", [("lit", "true", True)]))
            start = False
        elif text.startswith("&>", i):
            i += 3 if text.startswith("&>>", i) else 2
            parts, i = _target(text, i)
            out.append(("redir", ">", parts))
        elif c in "<>" and text[i + 1:i + 2] == "(":
            parts, i = _word(text, i)
            out.append(("word", parts))
            start = False
        elif c in "0123456789<>" and _REDIR.match(text, i):
            m = _REDIR.match(text, i)
            op, i = m.group(2), m.end()
            if op in {"<<", "<<-"}:
                delim, quoted, i = _heredoc_word(text, i)
                pending.append((len(out), delim, quoted, op == "<<-"))
                out.append(("redir", "<<", [("lit", "", True)]))
            else:
                parts, i = _target(text, i)
                if op in {">", ">>", ">|"} and m.group(1) not in {"", "1"}:
                    op = "2>"
                out.append(("redir", op, parts))
        elif c in ";&|()":
            m = _OPS.match(text, i)
            out.append(("op", m.group(0)))
            i, start = m.end(), True
        else:
            parts, i = _word(text, i)
            out.append(("word", parts))
            start = False
    return out


def _target(text, i):
    while text[i:i + 1] in {" ", "\t"}:
        i += 1
    if text[i:i + 1] in {"<", ">"} and text[i + 1:i + 2] == "(":
        return _word(text, i)
    parts, end = _word(text, i)
    return parts, end
