"""A suppression is absolute; approvals never override it."""
from .storage import suppression_id

KEYWORDS = ("STOP", "STOPALL", "UNSUBSCRIBE", "CANCEL", "END", "QUIT")


def is_stop(text, keywords=KEYWORDS):
    return isinstance(text, str) and text.strip().upper() in keywords


def check(db, recipient):
    if db.execute("SELECT 1 FROM suppressions WHERE recipient_id=?", (suppression_id(recipient),)).fetchone():
        return "block", "suppressed"
    linked = db.execute("SELECT 1 FROM people JOIN suppressions ON suppressions.recipient_id=people.person_id "
                        "WHERE people.handle_id=?", (suppression_id(recipient),)).fetchone()
    return ("block", "suppressed") if linked else None


def check_person(db, forms):
    """STOP under any written form of one or more people. A form the store can't key has others that it can."""
    for form in forms:
        try:
            stopped = check(db, form)
        except ValueError:
            continue
        if stopped:
            return stopped
    return None


def link(db, handles, people):
    """Record whose handle this is, so a STOP on their number or email covers it too.

    ``handles`` and ``people`` are the written forms of one handle and one person; no people means
    the owner says the handle is nobody a STOP could cover (his own channel, a group, a bot)."""
    for handle in handles:
        db.execute("DELETE FROM people WHERE handle_id=?", (suppression_id(handle),))
        for person in people or [None]:
            db.execute("INSERT OR IGNORE INTO people VALUES (?,?)",
                       (suppression_id(handle), suppression_id(person) if person else ""))


def matched(db, handle):
    return db.execute("SELECT 1 FROM people WHERE handle_id=?", (suppression_id(handle),)).fetchone() is not None
