"""Public hook policy orchestration. The host, never this plugin, sends."""
from datetime import datetime, timezone
from collections import OrderedDict
import json
import logging
import os
from threading import Event

from . import approval, consent, double_text, escalate, history, quiet_hours, stoplist, suppression, wording
from .classify import Context, Uninspectable, Unread, classify
from .programs import SEND, pinned
from .storage import body_hash

logger = logging.getLogger("hermes-gatekeeper")
RANK = {"pass": 0, "approve": 1, "block": 2}


def call_key(tool_name, args, context):
    return body_hash(json.dumps([tool_name, args, context.get("session_id", ""),
                                context.get("task_id", ""), context.get("tool_call_id", "")],
                               sort_keys=True, ensure_ascii=True, separators=(",", ":")))


def directive(outcome, rules, key=""):
    if outcome == "pass":
        return None
    result = {"action": outcome, "message": "Gatekeeper: " + ", ".join(sorted(set(rules))) +
              (". Send blocked." if outcome == "block" else ". Owner approval required through Hermes.")}
    if outcome == "approve":
        result["rule_key"] = "gatekeeper:" + key
    return result


class Gatekeeper:
    def __init__(self, settings, ledger, *, now=None, config_error=False):
        self.settings, self.ledger = settings, ledger
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.config_error = config_error
        self.unhealthy = Event()
        self.released = set()
        self.shells = OrderedDict()  # per session: the folder and plain variables the last command left
        self.session_cwd = lambda: ""
        self.trusted = {os.path.realpath(os.path.expanduser(p)): h
                        for p, h in getattr(settings, "trusted_scripts", {}).items()}

    def stopped(self, db, forms):
        """STOP on this profile's list or the shared one, for every written form and linked handle."""
        found = suppression.check_person(db, forms)
        shared = getattr(self.settings, "stop_list", "")
        if found or not shared:
            return found
        # A STOP that could not be shared when it came in is added now. Until that works, nothing is sent.
        listed = stoplist.share(shared, {r[0] for r in db.execute("SELECT recipient_id FROM suppressions")}, "profile")
        keys = stoplist.ids(forms)
        for key in list(keys):
            keys.update(r[0] for r in db.execute("SELECT person_id FROM people WHERE handle_id=? AND person_id!=''", (key,)))
        return ("block", "suppressed") if keys & listed else None

    def optout(self, who, source):
        """Save a STOP in this profile first, on its own, then on the shared list. Each is tried whatever
        happens to the other. ``stoplist.Unreadable`` means it is saved here and still has to be shared."""
        failed = None
        try:
            with self.ledger.transaction() as db:
                self.ledger.optout(db, who)
        except Exception as exc:
            failed = exc
        try:
            if getattr(self.settings, "stop_list", ""):
                stoplist.add(self.settings.stop_list, who, source)
        except stoplist.Unreadable:
            if failed is None:
                raise
        if failed is not None:
            raise failed

    def list_error(self, tool_name, args):
        self.error("stop_list_unreadable", tool_name, args)
        return {"action": "block", "message": "Gatekeeper: stop_list_unreadable. Send blocked. The shared STOP list (the file "
                "in the setting stop_list) can't be read or added to, so nobody can tell who said STOP. No approval gets "
                "past this; the owner repairs the file."}

    def evaluate(self, db, send, now):
        hard = (self.stopped(db, approval.recipient_forms(send.recipient) + approval.handle_forms(send.recipient)) or
                consent.check(db, send.recipient, send.channel, self.settings.require_consent))
        if hard:
            return [hard]
        contact = consent.contact(db, send.recipient, send.channel)
        rules = [quiet_hours.check(contact, now, self.settings.start, self.settings.end, self.settings.region_windows),
                 double_text.check(db, send.recipient, send.channel, send.thread, now=now.timestamp(),
                                   min_gap=self.settings.min_gap_seconds),
                 wording.check(send.message, self.settings.templates, json.loads(contact.get("variables", "{}")))]
        return [r for r in rules if r] or [("pass", "routine")]

    def _shell(self, kwargs):
        key = str(kwargs.get("task_id") or kwargs.get("session_id") or "")
        shell = self.shells.setdefault(key, {"cwd": "", "vars": {}})
        self.shells.move_to_end(key)
        while len(self.shells) > 256:
            self.shells.popitem(last=False)
        return shell

    def context(self, kwargs):
        shell = self._shell(kwargs)
        try:
            cwd = shell["cwd"] or self.session_cwd() or ""
        except Exception:
            cwd = ""
        owners = getattr(self.settings, "owner_targets", ())
        return Context(cwd=cwd, variables=shell["vars"], trusted=self.trusted,
                       owner=(lambda words: approval.owner_words(words, owners)) if owners else None,
                       files=getattr(self.settings, "check_scripts", True))

    def unread(self, why, tool_name, args):
        """Program text that sends or can't be read. No approval binds to text nobody has seen."""
        if why != SEND and getattr(self.settings, "unread_programs", "hold") == "log":
            try:
                with self.ledger.transaction() as db:
                    self.ledger.log(db, "unresolved", "unresolved", "", json.dumps([tool_name, args], sort_keys=True, default=str),
                                    "unread_program", "pass", self.now().timestamp())
                return None
            except Exception:
                logger.warning("Gatekeeper could not record an unread program; the call stays held.")
        self.error("unread_program", tool_name, args)
        return {"action": "block", "message": f"Gatekeeper: held, because {why}. Nothing ran. Write the command out with its "
                "real values, or put it in a script file and run that by its full path. If it is a script the owner "
                "wants to send with, the owner adds it to trusted_scripts."}

    def error(self, rule, tool_name, args):
        # Never serialize exception messages: they can include args, paths or bodies.
        try:
            with self.ledger.transaction() as db:
                self.ledger.log(db, "unresolved", "unresolved", "", json.dumps([tool_name, args], sort_keys=True),
                                rule, "block", self.now().timestamp())
        except Exception:
            logger.warning("Gatekeeper could not persist a blocked decision; send remains blocked.")
        return directive("block", [rule])

    def escalation(self, tool_name, args, kwargs):
        """Owner approval for a send-looking tool Gatekeeper cannot parse (never a pass)."""
        try:
            label = escalate.unrecognized_send(tool_name, args, self.settings)
        except Exception:
            label = "send-looking name"  # a broken matcher asks rather than waves the call through
        if label is None:
            return None
        try:
            name = escalate.safe_name(tool_name)
            with self.ledger.transaction() as db:
                # Tool name (when well-formed) in the channel column; arguments only as a hash.
                self.ledger.log(db, name if name == tool_name else "unrecognized_tool", "unresolved", "",
                                json.dumps([tool_name, args], sort_keys=True, default=str),
                                "unrecognized_send_tool", "approve", self.now().timestamp())
        except Exception:
            logger.warning("Gatekeeper could not persist an escalation; the approval request still stands.")
        try:
            key = call_key(tool_name, args, kwargs)
        except Exception:
            key = ""
        return {"action": "approve", "message": escalate.reason(tool_name, label), "rule_key": "gatekeeper:" + key}

    def before(self, tool_name="", args=None, **kwargs):
        result = self.decide(tool_name, args, **kwargs)
        if result is None or getattr(self.settings, "mode", "enforce") != "log":
            return result
        if result.get("action") != "modify":
            self.shadow(tool_name, result)
        return None

    def shadow(self, tool_name, result):
        """Log mode: record the would-be directive (rule names and tool name only, no args)."""
        try:
            from plugins.plugin_storage import plugin_data_dir
            path = plugin_data_dir("hermes-gatekeeper") / "shadow.jsonl"
            line = json.dumps({"ts": self.now().isoformat(), "tool": escalate.safe_name(tool_name),
                               "would": result.get("action"), "reason": result.get("message", "")[:300]},
                              sort_keys=True)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except Exception:
            logger.warning("Gatekeeper log mode could not write shadow.jsonl; ledger row still stands.")

    def _released_key(self, tool_name, args):
        return body_hash(json.dumps([tool_name, args], sort_keys=True, ensure_ascii=True, default=str))

    def _pass_released(self, tool_name, args):
        # after() must not read a released uninspectable send as a broken gate.
        try:
            self.released.add(self._released_key(tool_name, args))
        except Exception:
            pass
        return None

    def release(self, tool_name, args, rules):
        """A held send goes once on an approval (or to the owner's own channel); else the
        block message tells the agent how to ask. Never called for a suppression (STOP).
        Log mode reports what would happen without consuming an approval."""
        s = self.settings
        consume = getattr(s, "mode", "enforce") != "log"
        try:
            if approval.owner_only(tool_name, args, getattr(s, "owner_targets", ())):
                with self.ledger.transaction() as db:
                    self.ledger.log(db, "owner", "owner", "", json.dumps([tool_name, args], sort_keys=True, default=str),
                                    "owner_channel", "pass", self.now().timestamp())
                return self._pass_released(tool_name, args)
        except Exception:
            logger.warning("Gatekeeper owner-channel check failed; the send stays held.")
        if self.config_error or self.unhealthy.is_set():
            return directive("block", ["gate_unavailable"])  # a STOP may have been missed: nothing is released
        if not getattr(s, "approvals_ledger", ""):
            return directive("block", rules)
        try:
            key = approval.send_key(tool_name, args)
            approval.handles(tool_name, args)  # a send that names no recipient can't be released
        except approval.BindingError as exc:
            return {"action": "block", "message": "Gatekeeper: " + ", ".join(sorted(set(rules))) +
                    f". Send blocked. No approval can bind to it: {exc}."}
        except Exception:
            return directive("block", rules)
        try:
            sign_key = approval.load_key(getattr(s, "approvals_key", ""))
            asks = approval.find_approvals(s.approvals_ledger, key, approver=s.approver_profile,
                                           ttl_hours=s.approval_ttl_hours, now=self.now().timestamp(),
                                           sign_key=sign_key, covers=approval.covered(tool_name, args))
            if asks:
                with self.ledger.transaction() as db:
                    # an approval never overrides a STOP, terminal sends included.
                    named = approval.recipients(tool_name, args)
                    unmatched = [h for h in approval.handles(tool_name, args)
                                 if not any(suppression.matched(db, f) for f in approval.handle_forms(h))]
                    if unmatched:
                        return {"action": "block", "message": "Gatekeeper: unmatched_recipient. Send blocked. The target is a "
                                "handle, and a STOP is kept under a number or email, so it can't be checked. The owner "
                                "runs /gatekeeper link <handle> <number, email or nobody> once."}
                    named += [f for h in approval.handles(tool_name, args) for f in approval.handle_forms(h)]
                    if "uninspectable" in rules and not named:
                        return {"action": "block", "message": "Gatekeeper: uninspectable. Send blocked. The call names no "
                                "recipient, so STOP cannot be checked and no approval can release it."}
                    if self.stopped(db, named):
                        return directive("block", ["suppressed"])
                    for ask_id in asks:  # a used approval never shadows a newer one
                        if db.execute("SELECT 1 FROM approval_uses WHERE ask_id=?", (ask_id,)).fetchone():
                            continue
                        if approval.is_used(s.approvals_ledger, ask_id):
                            continue  # another profile spent it
                        if consume and not approval.use_once(s.approvals_ledger, ask_id):
                            continue
                        if consume:
                            db.execute("INSERT INTO approval_uses (ask_id, send_key, at) VALUES (?,?,?)",
                                       (ask_id, key, self.now().timestamp()))
                        self.ledger.log(db, "approved", ask_id, "", json.dumps([tool_name, args], sort_keys=True,
                                                                               default=str),
                                        "approved:" + ask_id, "pass", self.now().timestamp())
                        return self._pass_released(tool_name, args)
        except stoplist.Unreadable:
            return self.list_error(tool_name, args)
        except Exception:
            logger.warning("Gatekeeper approval lookup failed; the send stays held.")
        return {"action": "block", "message": approval.ask_hint(key, ", ".join(sorted(set(rules))),
                                                               getattr(s, "ask_command", ""),
                                                               tool_name.rsplit(".", 1)[-1])}

    def decide(self, tool_name="", args=None, **kwargs):
        context = self.context(kwargs)
        try:
            sends = classify(tool_name, args, context=context)
        except Unread as exc:
            return self.unread(str(exc), tool_name, args)
        except Uninspectable:
            result = self.release(tool_name, args, ["uninspectable"])
            if result is not None:
                self.error("uninspectable", tool_name, args)
            return result
        except Exception:
            return self.error("gate_error", tool_name, args)
        if not sends:
            held = self.escalation(tool_name, args, kwargs)
            if held is None and context.pins and getattr(self.settings, "pin_scripts", True) and \
                    tool_name.rsplit(".", 1)[-1] == "terminal":
                return {"action": "modify", "args": {"command": pinned(args["command"], context.pins)}}
            return held
        try:
            if self.config_error or self.unhealthy.is_set():
                return self.error("gate_unavailable", tool_name, args)
            now, key = self.now(), call_key(tool_name, args, kwargs)
            with self.ledger.transaction() as db:
                evaluations = [self.evaluate(db, send, now) for send in sends]
                outcome = max((r[0] for rules in evaluations for r in rules), key=RANK.get)
                for send, rules in zip(sends, evaluations):
                    rule = max(rules, key=lambda r: RANK[r[0]])[1]
                    decision = self.ledger.log(db, send.channel, send.recipient, send.thread, send.message,
                                               rule, outcome, now.timestamp())
                    # Deferred batches are checked again at each leaf; don't reserve twice.
                    if outcome != "block" and tool_name.rsplit(".", 1)[-1] in {"send_message", "terminal"}:
                        history.reserve(db, send.recipient, send.channel, send.thread, at=now.timestamp(),
                                        call_key=key, decision=decision)
            reasons = [r[1] for rules in evaluations for r in rules if r[0] != "pass"]
            if outcome == "block" and "suppressed" not in reasons:
                return self.release(tool_name, args, reasons)
            return directive(outcome, reasons, key)
        except stoplist.Unreadable:
            return self.list_error(tool_name, args)
        except Exception:
            return self.error("gate_error", tool_name, args)

    def observe_cwd(self, tool_name, result, kwargs):
        """A terminal keeps its folder between calls and reports it; relative scripts start there."""
        try:
            if tool_name.rsplit(".", 1)[-1] == "terminal":
                data = json.loads(result) if isinstance(result, str) else result
                if isinstance(data, dict) and isinstance(data.get("cwd"), str) and os.path.isabs(data["cwd"]):
                    self._shell(kwargs)["cwd"] = data["cwd"]
        except Exception:
            pass

    def inbound(self, **kwargs):
        from .inbound import observe
        return observe(self, **kwargs)

    def command(self, raw="", **kwargs):
        from .commands import command
        return command(self, raw, **kwargs)

    def after(self, tool_name="", args=None, result="", status="", **kwargs):
        self.observe_cwd(tool_name, result, kwargs)
        try:
            sends = classify(tool_name, args)
            if not sends or tool_name.rsplit(".", 1)[-1] not in {"send_message", "terminal"}:
                return None
            state = "failed" if status in {"blocked", "cancelled"} else None
            data = json.loads(result) if isinstance(result, str) else result
            if status == "ok" and isinstance(data, dict):
                if tool_name.rsplit(".", 1)[-1] == "send_message":
                    if data.get("success") is True and not data.get("skipped"):
                        state = "sent"
                elif type(data.get("exit_code")) is int and data["exit_code"] == 0:
                    state = "sent"
            if state and isinstance(kwargs.get("tool_call_id"), str) and kwargs["tool_call_id"]:
                with self.ledger.transaction() as db:
                    history.finish(db, call_key(tool_name, args, kwargs), state, at=self.now().timestamp())
        except Uninspectable:
            try:
                released = self._released_key(tool_name, args) in self.released
                self.released.discard(self._released_key(tool_name, args))
            except Exception:
                released = False
            if released:
                return None
            if status != "blocked":
                self.unhealthy.set()
                logger.warning("Gatekeeper observed an uninspectable send outcome; further sends are blocked.")
        except Exception:
            self.unhealthy.set()
            logger.warning("Gatekeeper send observation failed; further sends are blocked until owner repair and reload.")
        return None
