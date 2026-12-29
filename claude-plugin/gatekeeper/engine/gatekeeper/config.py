"""Strict settings validation: a malformed policy must not weaken the gate."""
from dataclasses import dataclass, field, fields
import re

from .quiet_hours import window
from .suppression import KEYWORDS
from .wording import validate_template


@dataclass(frozen=True)
class Settings:
    require_consent: bool = True
    start: str = "08:00"
    end: str = "21:00"
    region_windows: dict = field(default_factory=dict)
    min_gap_seconds: int = 0
    templates: tuple = ()
    stop_keywords: tuple = KEYWORDS
    escalate_unrecognized_sends: bool = True
    extra_send_tool_patterns: tuple = ()
    allow_tools: tuple = ()
    mode: str = "enforce"
    # held sends may go once on an approver verdict in the shared ledger ("" = off),
    # and sends to the owner's own channels need no ask (empty = none).
    approvals_ledger: str = ""
    approvals_key: str = ""
    approver_profile: str = "default"
    approval_ttl_hours: int = 24
    ask_command: str = ""
    owner_targets: tuple = ()
    # program text: read script files a command runs, pin them by hash at run time, and
    # the owner's own sending scripts, as {absolute path: sha256}.
    stop_list: str = ""  # one STOP list shared with other profiles, the send door and scripts
    unread_programs: str = "hold"
    check_scripts: bool = True
    pin_scripts: bool = True
    trusted_scripts: dict = field(default_factory=dict)

    @classmethod
    def parse(cls, data):
        if not isinstance(data, dict) or set(data) - {f.name for f in fields(cls)}:
            raise ValueError("unknown settings")
        result = cls(**data)
        if type(result.require_consent) is not bool:
            raise ValueError("require_consent must be bool")
        if type(result.min_gap_seconds) is not int or not 0 <= result.min_gap_seconds <= 2678400:
            raise ValueError("invalid minimum gap")
        if not isinstance(result.approvals_ledger, str) or len(result.approvals_ledger) > 512:
            raise ValueError("invalid approvals ledger")
        if not isinstance(result.approvals_key, str) or len(result.approvals_key) > 512:
            raise ValueError("invalid approvals key path")
        if not isinstance(result.ask_command, str) or len(result.ask_command) > 256 or not result.ask_command.isprintable():
            raise ValueError("invalid ask command")
        if not isinstance(result.approver_profile, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", result.approver_profile):
            raise ValueError("invalid approver profile")
        if type(result.approval_ttl_hours) is not int or not 1 <= result.approval_ttl_hours <= 168:
            raise ValueError("approval_ttl_hours must be 1-168")
        if (not isinstance(result.owner_targets, (list, tuple)) or len(result.owner_targets) > 32 or
                any(not isinstance(v, str) or not v.strip() or len(v) > 128 for v in result.owner_targets)):
            raise ValueError("invalid owner targets")
        if not isinstance(result.stop_list, str) or len(result.stop_list) > 512:
            raise ValueError("invalid STOP list path")
        if result.unread_programs not in ("hold", "log"):
            raise ValueError("unread_programs must be hold or log")
        if type(result.check_scripts) is not bool or type(result.pin_scripts) is not bool:
            raise ValueError("check_scripts and pin_scripts must be bool")
        if not isinstance(result.trusted_scripts, dict) or len(result.trusted_scripts) > 256 or any(
                not isinstance(p, str) or not p.startswith(("/", "~/")) or not isinstance(h, str)
                or not re.fullmatch(r"[0-9a-f]{64}", h) for p, h in result.trusted_scripts.items()):
            raise ValueError("trusted_scripts maps an absolute path to its sha256")
        if result.mode not in ("enforce", "log"):
            raise ValueError("mode must be enforce or log")
        if type(result.escalate_unrecognized_sends) is not bool:
            raise ValueError("escalate_unrecognized_sends must be bool")
        for values in (result.extra_send_tool_patterns, result.allow_tools):
            if (not isinstance(values, (list, tuple)) or len(values) > 256 or
                    any(not isinstance(v, str) or not v or v.strip() != v or len(v) > 128 for v in values)):
                raise ValueError("invalid tool list")
        window(result.start, result.end)
        if not isinstance(result.region_windows, dict):
            raise ValueError("invalid region windows")
        for region, hours in result.region_windows.items():
            if not isinstance(region, str) or not region or not isinstance(hours, (list, tuple)) or len(hours) != 2:
                raise ValueError("invalid region window")
            window(*hours)
        for values in (result.templates, result.stop_keywords):
            if not isinstance(values, (list, tuple)) or any(not isinstance(v, str) or not v.strip() for v in values):
                raise ValueError("invalid string list")
        if not result.stop_keywords or any(v.strip() != v or len(v.split()) != 1 for v in result.stop_keywords):
            raise ValueError("invalid STOP keywords")
        for text in result.templates:
            validate_template(text)
        return cls(**{**data, "templates": tuple(result.templates),
                      "stop_keywords": tuple(v.upper() for v in result.stop_keywords),
                      "extra_send_tool_patterns": tuple(result.extra_send_tool_patterns),
                      "allow_tools": tuple(result.allow_tools),
                      "owner_targets": tuple(result.owner_targets)})
