"""Observe only the public normalized, profile-scoped admission snapshot."""
import json
import logging

from . import consent, history, stoplist, suppression
from .storage import body_hash

logger = logging.getLogger("hermes-gatekeeper")


def stop_one(service, platform, target, text):
    try:
        service.optout(target, "inbound")
    except stoplist.Unreadable:
        # Kept in this profile. Every send here tries the shared list again first, and stays held until it works.
        logger.warning("Gatekeeper could not add a STOP to the shared list; sends are held until it can.")
    with service.ledger.transaction() as db:
        service.ledger.log(db, platform, target, "", text, "inbound_stop", "block", service.now().timestamp())


def observe(service, *, platform="", source=None, message_id="", text="", **kwargs):
    stop = suppression.is_stop(text, service.settings.stop_keywords)
    try:
        if platform in {"cli", "tui", "desktop", "local", ""}:
            return None
        if not isinstance(source, dict):
            raise ValueError("missing identity")
        sender, chat = source.get("user_id"), source.get("chat_id")
        dm = source.get("chat_type") == "dm"
        thread = source.get("thread_id") or ""
        if stop:
            targets = {r for r in (sender, chat if dm else None) if r}
            missed = None if targets else ValueError("missing STOP sender")
            for target in targets:  # one id that can't be kept never costs the other
                try:
                    stop_one(service, str(platform), target, text)
                except Exception as exc:
                    missed = exc
            if missed is not None:
                raise missed
            return {"action": "handled"}  # do not emit an unsolicited confirmation
        consent.channel_id(platform)
        if dm and chat:
            with service.ledger.transaction() as db:
                if message_id:
                    key = body_hash(json.dumps([platform, chat, thread, message_id], sort_keys=True))
                    if not db.execute("INSERT OR IGNORE INTO inbound_seen VALUES (?)", (key,)).rowcount:
                        return None
                history.reply(db, chat, platform, thread, at=service.now().timestamp())
    except Exception:
        # A missed STOP/reply must not leave outbound sends running as if storage were healthy.
        service.unhealthy.set()
        logger.warning("Gatekeeper inbound observation failed; repair records and reload before further sends.")
        if stop:
            return {"action": "handled"}
    return None
