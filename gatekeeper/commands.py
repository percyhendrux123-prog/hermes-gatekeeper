"""Local-human administration only; never registered as an agent tool."""
from datetime import datetime, timezone
import json
import re
import shlex

from . import consent, history, stoplist, suppression
from .approval import handle_forms, recipient_forms
from .storage import is_address, recipient_id
from .wording import validate_variables

USAGE = ("Usage: /gatekeeper [log [1-50] | optout <recipient> | "
         "consent <recipient> <channel> <source> <YYYY-MM-DD> <timezone|unknown> [region] | "
         "link <handle> <number, email or nobody> | revoke <recipient> <channel> | reply <recipient> <channel> [thread] | "
         "variables <recipient> <channel> '<JSON object>']")


def _local_context(platform, source):
    """True only for a local terminal/desktop session.

    The classic CLI, TUI and Desktop run plugin commands in the gateway that owns the
    session, which passes ``platform="local"`` and a ``SessionSource`` whose platform is
    local. Messaging platforms, or any source naming another platform, are refused.
    """
    if platform not in {"cli", "tui", "desktop", "local"}:
        return False
    if source is None:
        return True
    origin = source.get("platform") if isinstance(source, dict) else getattr(source, "platform", None)
    return getattr(origin, "value", origin) == "local"


def optout(service, who):
    """Never says somebody is stopped when the text matches nobody."""
    if not is_address(who) and (not who.strip() or re.search(r"[\s,;<>\"]", who) or re.match(r"chat(?:-\w+)?:", who, re.I)):
        return "Gatekeeper: that is not one person. Name them by number, email or handle, one at a time. Nobody was suppressed."
    try:
        service.optout(who, "owner")
    except stoplist.Unreadable:
        return ("Gatekeeper: saved in this profile. The shared STOP list can't be read or added to, so other profiles and "
                "scripts don't have it yet. This profile sends nothing until the list works, then adds it by itself.")
    return "Gatekeeper: recipient suppressed. Approval and new consent cannot override suppression."


def command(service, raw="", *, platform="", source=None, **kwargs):
    # Public calling-session keywords (plugin developer guide, slash commands).
    if not _local_context(platform, source):
        return "Only the local owner at a Hermes terminal or desktop can use Gatekeeper commands."
    try:
        parts = shlex.split(raw)
        if len(parts) == 2 and parts[0] == "optout":
            return optout(service, parts[1])
        with service.ledger.transaction() as db:
            if not parts:
                counts = {table: db.execute("SELECT count(*) FROM " + table).fetchone()[0]
                          for table in ("suppressions", "contacts", "decisions")}
                state = "needs attention" if service.config_error or service.unhealthy.is_set() else "ready"
                return (f"Gatekeeper: {state}; suppressed: {counts['suppressions']}; "
                        f"contacts: {counts['contacts']}; decisions: {counts['decisions']}. "
                        "Only hook-visible sends are gated. " + USAGE)
            name, args = parts[0], parts[1:]
            if name == "log" and len(args) <= 1:
                count = int(args[0]) if args else 10
                if not 1 <= count <= 50:
                    raise ValueError("invalid limit")
                rows = db.execute("SELECT * FROM decisions ORDER BY id DESC LIMIT ?", (count,)).fetchall()
                return "\n".join(f"{datetime.fromtimestamp(r['at'], timezone.utc).isoformat()} | {r['channel']} | "
                                 f"{r['recipient_id'][:12]} | {r['rule']} | {r['outcome']}" for r in rows) or "No decisions yet."
            if name == "link" and len(args) == 2:
                handle, person = args
                if person != "nobody" and not is_address(person):
                    raise ValueError("link a handle to a number or an email")
                suppression.link(db, handle_forms(handle), [] if person == "nobody" else recipient_forms(person))
                return "Gatekeeper: handle linked. A STOP on that person now covers it."
            if name == "consent" and len(args) in {5, 6}:
                recipient, channel, origin, date, zone, *region = args
                consent.record(db, recipient, channel, origin, date, "" if zone == "unknown" else zone, region[0] if region else "")
                return "Gatekeeper: channel consent recorded; suppression still applies."
            if name == "revoke" and len(args) == 2:
                consent.revoke(db, *args)
                return "Gatekeeper: channel consent revoked."
            if name == "reply" and len(args) in {2, 3}:
                history.reply(db, args[0], args[1], args[2] if len(args) == 3 else "", at=service.now().timestamp(), owner=True)
                return "Gatekeeper: owner-observed reply recorded. No consent was granted."
            if name == "variables" and len(args) == 3:
                recipient, channel, raw_values = args
                values = validate_variables(json.loads(raw_values))
                if not consent.contact(db, recipient, channel):
                    raise ValueError("record contact first")
                db.execute("UPDATE contacts SET variables=? WHERE recipient_id=? AND channel=?",
                           (json.dumps(values, sort_keys=True), recipient_id(recipient), channel))
                return "Gatekeeper: owner template variables saved."
        return USAGE
    except (ValueError, TypeError):
        return USAGE
    except Exception:
        return "Gatekeeper could not read or change its record. Check local storage and settings."
