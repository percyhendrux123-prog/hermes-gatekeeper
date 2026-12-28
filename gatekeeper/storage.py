"""Profile-local SQLite ledger; hashes instead of recipient/body content."""
from contextlib import closing, contextmanager
from hashlib import sha256
import re
import sqlite3
import unicodedata


def body_hash(value):
    return sha256(value.encode("utf-8")).hexdigest()


def canonical_recipient(value):
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ValueError("invalid recipient")
    if re.fullmatch(r"\+[0-9 ()-]+", value):
        value = re.sub(r"[ ()-]", "", value)
    if any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("invalid recipient")
    return value


def recipient_id(value):
    return body_hash(canonical_recipient(value))


def suppression_id(value):
    """Suppression identity: the canonical recipient, case-folded (addresses such as
    email are not case-sensitive, so a case variant must not escape an opt-out)."""
    return body_hash(canonical_recipient(value).casefold())


def is_address(value):
    """A phone number or an email address: a STOP is stored under these."""
    text = "".join(str(unicodedata.digit(c, c)) for c in unicodedata.normalize("NFKC", str(value)))
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", text)) or (
        re.fullmatch(r"\+?[\d\s()._/-]+", text) is not None and 10 <= len(re.sub(r"\D", "", text)) <= 15
        and not text.startswith("-"))


def thread_id(value):
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError("invalid thread")
    return body_hash(value)


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS contacts (recipient_id TEXT NOT NULL, channel TEXT NOT NULL, "
    "source TEXT NOT NULL, date TEXT NOT NULL, timezone TEXT NOT NULL, region TEXT NOT NULL, "
    "variables TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(recipient_id,channel))",
    # which person a chat handle belongs to; person_id '' = the owner says it is nobody on the STOP list
    "CREATE TABLE IF NOT EXISTS people (handle_id TEXT NOT NULL, person_id TEXT NOT NULL, "
    "PRIMARY KEY(handle_id,person_id))",
    "CREATE TABLE IF NOT EXISTS suppressions (recipient_id TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS approval_uses (ask_id TEXT PRIMARY KEY, send_key TEXT NOT NULL, at REAL NOT NULL)",
    "CREATE TABLE IF NOT EXISTS inbound_seen (event_hash TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, recipient_id TEXT NOT NULL, "
    "channel TEXT NOT NULL, thread_id TEXT NOT NULL, at REAL NOT NULL, direction TEXT NOT NULL, "
    "state TEXT NOT NULL, call_key TEXT, decision INTEGER UNIQUE)",
    "CREATE TABLE IF NOT EXISTS decisions (id INTEGER PRIMARY KEY, at REAL NOT NULL, "
    "channel TEXT NOT NULL, recipient_id TEXT NOT NULL, thread_id TEXT NOT NULL, "
    "body_hash TEXT NOT NULL, rule TEXT NOT NULL, outcome TEXT NOT NULL)",
)


class Ledger:
    def __init__(self, connect):
        self.connect = connect

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            try:
                for statement in _SCHEMA:
                    db.execute(statement)
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def optout(db, recipient):
        db.execute("INSERT OR IGNORE INTO suppressions VALUES (?)", (suppression_id(recipient),))

    @staticmethod
    def log(db, channel, recipient, thread, message, rule, outcome, at):
        return db.execute(
            "INSERT INTO decisions (at,channel,recipient_id,thread_id,body_hash,rule,outcome) "
            "VALUES (?,?,?,?,?,?,?)",
            (at, channel, recipient_id(recipient), thread_id(thread), body_hash(message), rule, outcome),
        ).lastrowid
