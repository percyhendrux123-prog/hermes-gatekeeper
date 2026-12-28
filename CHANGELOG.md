# Changelog

## 0.3.0

- Text handed to an interpreter is worked out before it runs: variables, `eval`, pipes into a shell, `base64`, functions, loops and files written in the same command. What can't be read is held.
- Script files are read, followed when they call each other, and pinned by SHA-256 so a file changed before the command starts does not run. A script that another step of the same command can change is held. New settings `unread_programs`, `check_scripts`, `pin_scripts` and `trusted_scripts`.
- Programs that run other programs (`osascript`, `open --args`, `git` pagers and aliases, `man -P`, `less`, `at`, `crontab`, `entr`, `socat`, `nc`, `awk`, `make`, `npm run` and more) are judged by what they run. `shortcuts run` and Automator are held.
- `execute_code`, `process_manage` input and `cronjob_manage` scripts get the same check.
- `/gatekeeper link <handle> <number, email or nobody>`: an approved send to a handle needs to know whose it is, so a STOP on the person covers it. A Gmail reply, a saved draft or a send with no named recipient can no longer be released.
- STOP matches a number however it is written (with or without `+1`, dots, `_`, `/`, other scripts' digits), on plain sends too, and covers everyone in a chat named by `--chat-id`, `--chat-guid` or `--chat-identifier`, quoted or not.
- `stop_list`: one STOP list shared by every profile, the send door and your own scripts. A STOP is saved in the profile first, then shared. `python3 -m gatekeeper.stoplist check` says ok only for a person or chat it can fully name; `export` copies the STOPs a profile already holds.
- Approvals contract 2, shared with front-desk 0.5.0: a no is final, and standing approvals the owner turned on count for exactly the command they name, within their hours when the send goes, for a day at most.
- `python3 -m gatekeeper.hashes <script>` lists every file a trusted script uses; each needs its own line.
- Reading one call is limited to 8 seconds, 300 project files and 8 MB of expanded text. Past that the call is held.
- A venv made and used in one command is no longer held.
- An approval counts only for the exact command and message files the approver was shown (needs front-desk 0.5.0), once across all profiles, and only when the send is the whole command. Batches can't be approved. After a missed STOP nothing is released.
- Long message files are checked in linear time.
- Reading Gmail through `gws` from Python with a variable argument is no longer held.
- New, optional: the send door (`send_door/`). The send login, the STOP list and the owner's yes live with another OS user.
- **Before you upgrade:** scripts of yours that send are held until you add them to `trusted_scripts`, unless they only reach `owner_targets`. If your `terminal` runs in a container or on another machine, set `check_scripts: false`.

## 0.2.0

- `mode: log` writes every decision and lets the call through; `enforce` stays the default.
- `gws gmail` sends are read like the others. Replies, draft sends and uploads are blocked because the recipient or text is hidden.
- A command that only mentions a send (a search, quoted text, a heredoc to a file) is no longer blocked. Sends inside substitutions, launchers, loops, `ssh`, and shell or Python code in a terminal call are.
- `owner_targets`: plain sends to the owner's own channels pass without an ask. Default empty.
- `approvals_ledger`, `approvals_key`, `approver_profile`, `approval_ttl_hours`, `ask_command`: a blocked send can run once on a signed approval bound to the exact command and body files. Default off. A STOP is never overridden, and a send that names no recipient can't be released.
- README corrected: it now lists the approvals ledger, the key file, body files and the Messages chat member list as things the plugin reads.

## 0.1.0

- Deterministic absolute suppression (case-insensitive), per-channel consent and recipient-local quiet-hour rules.
- Native Hermes approval directives for unknown timezone, unanswered/pending threads, minimum gaps and non-template wording.
- Exact templates filled only from local-owner variables; no model-filled approval shortcut.
- Hashed local decision log and atomic conservative thread reservations, with replay/order regressions.
- Bounded inspection of literal `hermes send` (including `-p/--profile`) and `imsg send` terminal commands, any hook-visible `send_message`, and deferred batches.
- Public normalized inbound STOP/DM reply observation and local-owner administration commands (accepted from gateway-owned local sessions, refused from messaging platforms).
- Escalate-on-unrecognized-send-tool: a tool call Gatekeeper cannot parse whose name matches a conservative send vocabulary (`connectors__<app>__<tool>`, `mcp__<server>__<tool>` and `mcp_<server>_<tool>`, plain names) returns a native `approve` directive stating that consent, STOP and quiet hours cannot be checked; `cronjob_manage`/`cronjob` create/update/run with a delivery target does the same. Read-only, delete and draft-only names stay allowed. Each escalation is written to the hashed decision log as rule `unrecognized_send_tool`.
- New settings `escalate_unrecognized_sends` (default true), `extra_send_tool_patterns` and `allow_tools` (both default empty).
- Explicit scope, storage, approval-policy and inbound-visibility disclosures. No transport, network, subprocess or model calls.
