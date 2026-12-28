# Gatekeeper

> **Part of the seat**, a collection of Hermes plugins that work together: watch, decide, act, prove, hand off. This one covers **act**: it checks the messages it recognizes against your rules. [See the whole collection](https://github.com/percyhendrux123-prog#the-seat-a-collection-of-hermes-plugins).

**A deterministic gate for recognized outbound messaging calls in Hermes.**

- **What it does:** checks the outbound messages it recognizes against the owner's rules (consent, STOP, quiet hours, no double texts, approved wording) before they send. The agent drafts; Hermes, not this plugin, does any permitted send and owns the approval prompt.
- **Why it matters:** a message to a person can't be taken back, so the rules run in code before the send instead of in the model's judgment.
- **Install:** `hermes plugins install hermes-gatekeeper && hermes plugins enable hermes-gatekeeper` (official Hermes plugin catalog).
- **Tests:** `pytest -q -W error` runs in CI on Linux and macOS, Python 3.11 to 3.13. Not run against live messaging platforms.

**Gatekeeper enforces rules the owner configures; not legal advice and not a compliance guarantee.**

**Read "What it gates, and what it does not" before relying on it.** In a stock Hermes
agent turn the model has no `send_message` tool, so the call this plugin practically
sees is a literal `hermes send …`, `imsg send …` or `gws gmail` send run through the
`terminal` tool. Those are checked in full (suppression, consent, quiet hours, threading,
wording).
Other tools whose *names* look like a send (connector, MCP and plain tools, and a
`cronjob_manage` create/update/run with a delivery target) are **not** checked for
consent, STOP or quiet hours; they only require owner approval. Code a command runs is read
first: shell wrapping, `python -c`, heredocs, variables, piped or encoded text, script files and
`execute_code`. If it sends, or can't be read, the call is held. Browser or computer-use driving
of an app is not seen at all.

**Reading text has a limit.** An agent that can run code as you, with your send login, can hide a
send from any reader. The optional [send door](#the-send-door-when-the-agent-can-write-its-own-scripts)
closes that: the login moves to another OS user.

Version 0.3.0. Version 0.1.0 was checked against Hermes v0.23.0 with the real plugin loader, hook
dispatcher and agent loop (scripted local model, stub send executables, invented
contacts); it has not been run against live messaging platforms. The send-looking-tool
escalation was tested with unit tests against synthetic hook contexts, not on a running
Hermes host.

## Install

```sh
hermes plugins install hermes-gatekeeper
hermes plugins enable hermes-gatekeeper
```

Installing by catalog name gets the reviewed, pinned revision, not an unreviewed branch.
Requires Hermes >=0.22.5, Python >=3.10 and Linux or macOS with timezone data.
There are no third-party runtime dependencies or API keys. Restart/reload Hermes
after changing settings; the policy is loaded at registration.

## What it gates, and what it does not

Gatekeeper registers `pre_tool_call`, `post_tool_call`, `post_gateway_admission`
and the local-owner `/gatekeeper` command. It registers no model tools, middleware,
transport, background job or core override.

* **What a live agent turn actually reaches.** The model-callable tool that can
  send is `terminal`: Gatekeeper inspects literal `hermes send`, `imsg send` and `gws gmail`
  send commands there (including calls to `terminal` made from inside `execute_code`
  scripts, which Hermes also routes through the hooks). Hermes's `send_message` is
  **not currently registered** as a model-callable tool (see `toolsets.py` and the
  note at the top of `tools/send_message_tool.py` in Hermes). Gatekeeper still
  evaluates a `send_message`
  call if one ever traverses `pre_tool_call` (for example from another plugin), using
  `{"target":"platform:recipient[:thread]","message":"literal text"}`; `action=list`
  is read-only and unsupported actions/options are blocked, not guessed. Gatekeeper
  does not register or resurrect that tool.
* **Send-looking tools it cannot parse: owner approval, no policy check.** With
  `escalate_unrecognized_sends` on (the default), any other tool call whose **name**
  matches the send vocabulary below returns an `approve` directive:
  `Gatekeeper: unrecognized send tool <name>; owner approval required. Gatekeeper
  cannot check consent/STOP/quiet hours for this tool.` This covers hosted connector
  tools (`connectors__<app>__<tool>`, e.g. `connectors__gmail__send_email`,
  `connectors__x__create_post`), MCP tools (`mcp__<server>__<tool>`, and the older
  `mcp_<server>_<tool>` spelling, e.g. `mcp_twilio_send_sms`) and plain tool names
  (`send_tweet`, `reply_to_thread`). **Gatekeeper does not parse these calls, so it
  cannot look up the recipient and cannot apply suppression, consent, quiet hours,
  threading or wording rules to them.** Approval is the only control. A suppressed
  recipient reached through such a tool is asked about, not blocked.

  The vocabulary is matched on whole words of the tool name (case-insensitive, camelCase
  split, the `connectors__<app>__` / `mcp__<server>__` prefix ignored so an app called
  `notify` or `sms` is not mistaken for a verb; both the full name and each name segment
  are checked): `send`, `resend`, `reply`, `tweet`, `publish`; the nouns `sms`, `mms`, `dm`;
  `text_message`; `post` with `message|msg|tweet|status|update|comment|reply|text|dm|toot|thread|story|to`
  or after `create|new|add|make|write|submit|compose|schedule`; `message(s)|msg` after
  `send|post|create|new|add|make|write|submit|compose|schedule` (or before `create|post|new`);
  `compose`/`forward` with `email|mail|message`; `comment` creation on a social-network
  name (`x`, `twitter`, `instagram`, `facebook`, `linkedin`, `tiktok`, `youtube`,
  `reddit`, `mastodon`, `bluesky`, `threads`, …); `notify` only when the name or
  arguments point at a person or channel; the bare tool names `email`/`mail`, and
  `message`/`chat`/`text` only when called with a send action or a target plus a body;
  glued forms such as `sendmail`, `sendEmail`, `createPost`. A leading read, delete or
  draft word keeps a tool allowed: `list`, `get`, `search`, `read`, `fetch`, `find`,
  `count`, `query`, `lookup`, `view`, `show`, `describe`, `retrieve`, `download`,
  `export`, `check`, `history`, `inspect`, `summarize`, `validate`, `delete`, `remove`,
  `cancel`, `archive`, `mark`, `trash`, `discard`, `draft`. So
  `connectors__gmail__list_messages`, `connectors__gmail__get_message`,
  `mcp_slack_search_messages`, `read_message`, `message_count`, `draft_email`
  and `create_draft` are not escalated, while `get_and_send` and `draft_send_email` are.
  The matcher looks only at the tool name, never at message text. It is a bounded list,
  not a detector: a sender with an unrelated name (`push`, `blast`, `zap`) is not
  caught unless you add a pattern.
* **`cronjob_manage` / `cronjob`.** A `create`, `update`, `edit`, `run`, `run_now` or
  `trigger` action that also carries a `deliver`, `target` or `failure_deliver` other
  than `local` requires approval. `list`, `pause`, `resume`, `remove` and `cancel` do not,
  and neither does a `run` of an existing job (its stored delivery target is not in the
  call) or a `create` that omits `deliver` (the host then addresses the originating
  chat).
* **Not reached at all:** browser/computer-use driving of a messaging app; what an installed
  or compiled program does by itself; platform tools whose names do not match the vocabulary; and any tool
  with an unrelated name. Direct helper use by the CLI, cron, notifier or adapters is not
  a tool-hook call. Ordinary gateway replies and streaming are not gated. Under
  `--yolo`, `approvals.mode: off` and `hermes -z` the host auto-approves every `approve`
  directive, so the escalation above does nothing there.
* Recognized `terminal` commands are `hermes send` and `imsg send`, including
  explicit executable paths, `hermes -p NAME send` / `--profile NAME`, and
  `hermes-agent`. Simple, single-line literal forms can be evaluated:

  ```text
  hermes send --to sms:+1-555-0100 'Demo notice.'
  imsg send --service sms --to +1-555-0100 --text 'Demo notice.'
  ```

  These are syntax examples, not commands the plugin runs. For `hermes send` only
  `--to`/`-t` and one literal message are understood; `--file`, `--subject`,
  `--mention`, `--json`, `-q`, `--to=…`, stdin bodies and any other global option
  before `send` are blocked as uninspectable. `imsg` needs explicit
  `sms` or `imessage` service; auto-service, chat-id lookup, file/stdin bodies,
  subject/attachment flags, wrappers (`env`, `sh -c`, `python -m hermes_cli.main`),
  pipelines and compound commands are blocked.
  Expansion-bearing characters (`$`, backticks, `*?[]{}~`) and raw newlines/continuations
  are conservatively blocked **even when quoted**, rather than approximating shell
  expansion. `hermes send --list` remains read-only.
* `gws gmail +send` and `+forward` are read from literal `--to`, `--cc`, `--bcc` and `--body`;
  `gws gmail users messages send` from the To/Cc/Bcc headers and text inside a literal `--json`
  body. Replies, draft sends and uploads hide the recipient or the text, so they are blocked.
* **Running a send versus mentioning one.** `grep "imsg send" notes.md` or writing the words to a
  file is not a send. A send inside `$(...)`, `xargs`, `env`, `ssh`, a loop, a heredoc to an
  interpreter, or Python that starts a process is.
* **Text handed to an interpreter.** For `sh -c`, `eval`, a pipe into a shell, `python -c`,
  `osascript -e` and the like, Gatekeeper works out what will run: assignments, loops, functions,
  heredocs, `printf`, `base64`, files written earlier in the same command, and variables set in an
  earlier call. If it still can't tell (an unset variable, a download piped into a shell), the call is held.
* **Programs that run other programs** are judged by what they run: `git -c core.pager=` and aliases,
  `PAGER`, `man -P`, `less +!`, `awk system()`, `find -exec`, `xargs`, `at`, `crontab`, `entr`, `tmux`,
  `socat`, `nc -e`, `open --args`, `tar`, `vim`, `make`, `npm run` and more. `shortcuts run`, Automator
  and hooks from a custom git folder are held, because there is nothing to read.
* **Script files** are opened read-only and judged by their content, up to 512 KB, and followed through
  4 levels of scripts and 300 imported project files. A script that is missing, larger, has zero bytes in it, uses
  more files than that, or is reached through a link out of its folder is held. So is a call that takes more than 8 seconds to read.
  A script that passes is pinned: the command runs behind a `sha256sum` (or `shasum`) check, so a file
  changed before the command starts does not run.
* **A script that a step in the same command can change is held**, because that step runs after the check: an edit,
  `git pull`, an unpacked archive, a program that writes files, also in a loop or in the background. Run that step first, on its own,
  then the script. The gate can't see a different program that changes the file while the command is running, or
  code that hides which file it writes. The send door covers both.
* Files on another machine or in a container can't be read; `ssh`
  commands are judged by their text only.
* **Your own sending scripts** need a line in `trusted_scripts`, or they are held. A script that only
  reaches a channel on `owner_targets` passes.
* **Other tools that run code:** `execute_code`, text typed into a running program with `process_manage`,
  and a script given to `cronjob_manage` get the same check.
* Deferred `tool_call` / `multi_tool_use.parallel` batches are recursively checked;
  the strictest decision wins. Malformed/oversized/deep batches block. Leaves are
  checked again; the outer batch does not create duplicate send reservations.
  Only `send_message` and `terminal` leaves are parsed by the batch check itself. A
  send-looking leaf such as `connectors__gmail__send_email` is escalated when Hermes
  dispatches it, because every batched call fires its own `pre_tool_call`.
* This is **not an egress firewall or an OS sandbox**. A script that talks to a messaging
  service's own web address (`curl`, `requests`), renamed tools and arbitrary connector tools are
  out of scope, and a command built to hide can still fool a reader. The send door is the answer to
  that. Other hooks/middleware
  can rewrite arguments later; Gatekeeper cannot guarantee the final delivered
  payload in that composition. Local code/config/database edits can defeat it, and
  sessions started with `--safe-mode`/`--ignore-user-config` load no plugin hooks.

Use stable recipient/chat IDs, not directory/display names or implicit home channels.
`#channel` aliases are refused. Telegram/Discord/Slack thread suffixes are separated;
other platform address strings (including Matrix server names) remain intact.
Phone-format spaces/parentheses/hyphens after `+` normalize for record matching.
Consent and thread history match identities as exact, case-sensitive strings;
suppression matches case-insensitively, so a case variant of an opted-out address
is still suppressed. There is no address-book,
account or group-membership lookup. A STOP is kept under a number or email, so an approved terminal send to
a handle (`@name`, a chat id) stays blocked until you link the handle to a person once. Suppressing a person's user ID does not
prove every alternate DM chat/group/address for them is suppressed; record each
known identity. `require_consent: true` blocks unrecorded alternate addresses.

## Decision rules

| Rule | Result |
|---|---|
| Suppressed recipient, however the number is written, or anyone in a chat the send names | **block**, always; approval or new consent cannot override |
| Missing consent for this channel | **block** by default |
| Outside known recipient-local permitted hours | **block** |
| Unknown/missing/invalid recipient timezone | **approve**; never infer location |
| Pending or unanswered outbound in this thread | **approve**, however old |
| Configured minimum gap not elapsed, even after a reply | **approve** |
| Not an exact owner-filled approved template | **approve** |
| Send-looking tool Gatekeeper cannot parse (connector, MCP, plain name, cron delivery) | **approve**; consent, STOP and quiet hours are *not* checked |
| Every applicable rule passes | no Gatekeeper veto; other Hermes guards still apply |
| A send to a channel on `owner_targets`, and nobody else | passes; the text is not inspected |
| A blocked send with a signed approval for that exact command, read by the approver | passes **once** across all profiles; never past a STOP, never after a missed STOP |
| An approved send to a handle nobody linked to a person | **block** (`unmatched_recipient`) |
| Program text or a script that sends, or that can't be read | **block** (`unread_program`); no approval releases it |
| The shared STOP list can't be read or added to | **block** (`stop_list_unreadable`); no approval releases it |
| Invalid settings, unreadable/corrupt storage, log failure or evaluation error | **block** recognized sends |

`block` outranks `approve`. The default permitted window is **08:00 inclusive to
21:00 exclusive**, in the stored IANA timezone, with DST handled by `zoneinfo`.
Overnight windows are supported; equal endpoints are invalid. Region/state
windows are **owner-supplied**, not a built-in jurisdiction or legal database.

An `approve` directive requests Hermes's native approval gate. It is not an
independent observation of a fresh human answer: host approval modes (including
smart/YOLO/off), unattended behavior and cached scopes remain host-owned. With no
human or approval bridge present (for example a plain scripted turn) the host fails
closed and the send does not run. But `hermes -z`/`--oneshot`, `--yolo` and
`approvals.mode: off` auto-approve, so in those modes every `approve` rule above is
a no-op and only the `block` rules (suppression, consent, quiet hours, errors)
still stop a send. Gatekeeper
never auto-answers a prompt or disables a guard. Its rule key binds the current
arguments/session/call, but it does not override host approval policy. Policy is
checked at the hook boundary, not rechecked after a delayed approval; a suppression
or policy change while a call is waiting does not retroactively cancel that call.
Use a host configuration requiring human review; do not rely on this as universal
or immutable outbound authorization.

## Owner setup and commands

Every `/gatekeeper` command, including status/log, requires a local session: the
host-supplied `platform` is `cli`, `tui`, `desktop` or `local` and `source` is either
`None` or a source whose platform is `local` (Hermes runs slash commands of local
sessions in the gateway and passes such a source). Messaging platforms, remote
sources and missing context are refused. This trusts the local
OS/session owner; it is not a second authentication factor. These commands are
not agent-callable tools. All examples below are invented demo data.

```text
/gatekeeper
/gatekeeper log 10
/gatekeeper optout +1-555-0100
/gatekeeper consent +1-555-0101 sms synthetic-form 2026-01-01 America/Chicago TEST
/gatekeeper consent demo@example.com email synthetic-form 2026-01-01 unknown
/gatekeeper revoke +1-555-0101 sms
/gatekeeper link @demo_handle +1-555-0101
/gatekeeper link telegram:-1001234 nobody
/gatekeeper variables +1-555-0101 sms '{"topic":"TEST"}'
/gatekeeper reply +1-555-0101 sms
/gatekeeper reply 15550101 telegram 42
```

Consent stores recipient hash, channel, source, date, timezone and optional region.
`unknown` explicitly records no timezone. `revoke` retains location/variable metadata
but removes consent. New consent never removes suppression. V1 deliberately has
**no unsuppress command and no approval override** for an optout.

`link` says whose handle that is. A STOP on that number or email then covers the handle too, whichever
came first. `nobody` means you checked it: your own group, a bot, a channel. One link covers a group's topics.

`reply` is the owner's attestation that a reply was actually observed in that
recipient/channel/thread. It also settles that thread's uncertain pending sends;
use it only after independently checking them. It grants no consent and lifts no
suppression. Log output shows timestamps, channel, shortened recipient hash,
rule and outcome, never message text or exception details.

### Settings

Under `plugins.entries.hermes-gatekeeper.settings` (or the plugin's settings UI):

```yaml
require_consent: true
start: "08:00"
end: "21:00"
region_windows:
  TEST: ["09:00", "20:00"]
min_gap_seconds: 0
templates:
  - "Demo notice for ${topic}."
stop_keywords: [STOP, STOPALL, UNSUBSCRIBE, CANCEL, END, QUIT]
escalate_unrecognized_sends: true
extra_send_tool_patterns: ["mcp__acme__*push*"]
allow_tools: ["connectors__gmail__send_email"]
mode: enforce
approvals_ledger: ""
approvals_key: ""
approver_profile: default
approval_ttl_hours: 24
ask_command: ""
owner_targets: []
stop_list: ""
unread_programs: hold
check_scripts: true
pin_scripts: true
trusted_scripts:
  /Users/me/bin/send-report.sh: 5e88...64 hex characters...
```

* `trusted_scripts` lists your own scripts that may send, with the SHA-256 of each
  (`shasum -a 256 <file>`). Only those exact bytes pass, and what they send is not checked. Update the
  hash when you edit the script. Every project file it imports, sources or runs needs its own line, or the script is held.
  From the plugin's folder, `python3 -m gatekeeper.hashes <script>` prints all of them. Don't list a script that runs
  whatever it is given, and note that installed packages it imports are not checked.
* `stop_list` is one STOP list for everything that sends. Without it, each profile keeps its own, and a
  script that sends by itself reads none. Make it once, set the path in every profile, and have your own scripts ask
  it before they send. The commands run from the plugin's folder:

  ```sh
  cd ~/.hermes/plugins/hermes-gatekeeper
  python3 -m gatekeeper.stoplist new ~/.hermes/stop-list.jsonl
  python3 -m gatekeeper.stoplist export ~/.hermes/stop-list.jsonl <data.db of each profile>
  python3 -m gatekeeper.stoplist check ~/.hermes/stop-list.jsonl +1-202-555-0100   # or chat-id:72
  ```

  `check` exits 0 and prints `ok` only when it is sure: a whole number, an email, or a chat whose every member it can
  name, and no STOP. It exits 3 for a STOP and 2 when it can't tell (a name, a handle, a WhatsApp address, two people in
  one argument, a damaged list). Send only at 0. A Telegram id is 3 or 2, never 0. The list holds hashes, no names or numbers.
  A profile saves a STOP in its own record first. If the list can't be read or added to, Gatekeeper holds every send it
  checks and says so, and adds the STOP as soon as it can. Sends to `owner_targets` and from `trusted_scripts` still go.
* `unread_programs: log` lets text the gate can't read run, and writes it to the decision log as
  `unread_program`. In four days of our own agents' work about 1 terminal call in 20 would have been held for that reason,
  mostly edit-a-script-then-run-it in one command, so start with `log`, look, then `hold`. The agent gets past it by running the two
  steps as two calls. A send the gate can see is held either way.
* `check_scripts: false` stops reading script files. Use it only when the `terminal` tool runs in a
  container or on another machine, where the gate would look at the wrong disk. `pin_scripts: false`
  leaves out the hash check in front of the command.

* `mode: log` checks every call the same way, writes what it would have done to the log and to
  `shadow.jsonl`, and lets every call through, STOP included. Use it only to measure.
* `owner_targets` (default empty) lists your own channels, for example `chat:12` or your number. A
  plain send whose every recipient is on the list passes without consent, quiet hours or wording
  checks. The list covers one simple command, with no variables or chained commands.
* The approval settings are explained next.

* `escalate_unrecognized_sends` (default `true`) turns the send-looking-name approval
  and the `cronjob_manage` delivery approval on or off together. Turning it off removes
  that protection entirely.
* `extra_send_tool_patterns` (default empty) adds case-insensitive `fnmatch` globs
  (`*`, `?`) tested against the full tool name and each name segment. A match
  escalates; read-word exemptions do not apply to your own patterns.
* `allow_tools` (default empty) lists **exact**, case-sensitive tool names you trust.
  Those are never escalated by this check. It does not switch off any check on
  `send_message` or `terminal`, and trusting a connector tool also means trusting every
  recipient it can reach, because Gatekeeper cannot check consent, STOP or quiet hours
  for it.
* Invalid values (a non-boolean switch, a non-list, an empty, padded or over-long
  entry) make the whole settings block invalid: recognized sends are blocked until it is
  fixed, and the name-based escalation keeps running on its defaults.

#### Letting one blocked send through

Off unless you set both `approvals_ledger` and `approvals_key`. The
[front-desk](https://github.com/percyhendrux123-prog/hermes-front-desk) plugin writes both files.

1. The block message gives the agent a `send_key`. It is a hash of the exact command, its working
   directory and the bytes of every body file it names.
2. The agent asks for approval with that key. The profile named in `approver_profile` approves or
   refuses, or passes the question to you.
3. An approval counts only if its row is signed with the key file (your own answer has to be a line that names the ask, `yes ASK-1a2b3c4d`), names this `send_key`, says the
   approver was shown this exact command and these exact message files, is at
   most `approval_ttl_hours` old and has not been used by any profile. Then the identical command runs once.
   The send has to be the whole command: no `cd ... &&`, loop, pipe or batch with it.
   A signed no is final, also after a yes.

A **standing approval** lets one kind of send through without a new question each time. It counts only while your own signed
yes to that exact rule is in the ledger, you haven't taken it back with `no ASK-...`, its end date hasn't passed, the rule's hours are open
at the moment the send goes (by this computer's clock), and the command is the rule's word for word. Only a `<file>` or `<text>` word may
differ. Once let through it can wait a day at most, whatever `approval_ttl_hours` says. Front-desk checks how often it may be used and which
folder its files come from. STOP still beats it.

The approver cannot approve its own ask; the one exception is an ask filed by a kanban worker
that front-desk marked `self_approved`. A send with a variable, a pipe, a relative path or any other
part Gatekeeper cannot pin down can't be approved, and neither can one that names no recipient (a Gmail
reply, a saved draft, a send to a default channel).
STOP is checked again before release, on every number and address in the command and its body files.
For a chat (`imsg --chat-id`, `--chat-guid`, `--chat-identifier`) that means reading who is in it from the
Messages database; if one member can't be named by number or email, the send stays blocked. A message file has to be inside double
quotes, `"$(cat /abs/file)"`, and can't start with `-`. A file with `MEDIA:` in it is refused, because that line attaches another file. Anyone who can read the key file can sign an approval, so keep it
0600 and away from agents; Gatekeeper refuses a key that others can read.

`ask_command` replaces the tool name in the block message with a command of your own, for profiles
that don't load front-desk.

Template variables come **only** from local-owner recipient records, never tool
arguments/model-provided fill values. `$topic` and `${topic}` are simple string
substitutions; `$$` means a literal dollar sign. No Python expressions, attribute
access or recursive substitution. Missing variables do not match. Case, whitespace
and punctuation must match exactly. With no templates (the default), every message
requires approval. `min_gap_seconds` defaults to 0 and adds an optional gap of up to
2,678,400 seconds; it never expires an unanswered-thread hold. Setting
`require_consent: false` disables only the consent check—not suppression, quiet
hours, threading or wording. It is an explicit reduction in protection.

## The send door: when the agent can write its own scripts

Everything above reads what the agent is about to run. The door takes away what a hidden send needs.
A second OS user owns the send program's login, the STOP list, the waiting asks, the signing key and
the receipts. The agent's user gets one socket: send this exact text to this exact person.

```text
agent user (Hermes, its tools, its scripts) ─ socket ─ door user ─ STOP, your yes, quiet hours ─ send login
```

- **Nothing goes without your yes** to that exact text, person and channel. It is good for one send
  within a day. Change a letter and the door asks again.
- **The agent never sees your yes.** It is told "waiting". The question, with a one-time code, goes to you
  through your own `notify` command. You answer as the door's user, or through `replies`, a command that reads
  a channel only the door can see. Never answer in your agent's chat.
- **STOP is absolute** and is checked again at the moment of sending. The agent may add a STOP. Nothing on the
  socket can remove one.
- **At most once.** The yes is used up on disk before the send program starts. A crash can lose a message,
  never repeat one. Every step is a signed receipt chained to the one before
  (`receipts` checks the chain). If the receipt can't be written, nothing is sent.
- Text with hidden or direction-changing characters is refused, so what you read is what goes out.

[`tests/two_users/linux.sh`](tests/two_users/linux.sh) runs in CI with two real users in a container and a
made-up send program. Sixteen ways to hide a send all work when the agent has the login, and none work with the door.
Then it goes for the door itself: its files, memory, socket, code and user. Setup is in the
docstring of [`send_door/door.py`](send_door/door.py).

What holds is the operating system, so the split has to be real. The agent's user must not be root, have `sudo`
without a password, control a root Docker daemon, or hold any other login that can send.

**Where it can't run yet**

- **Messages on a Mac.** Apple ties sending to the user signed in at the screen and to that app's permissions. The
  door's user would need its own signed-in desktop session with its own Messages account. We have not tested
  that. A gateway that sends with a token or key fits today.
- **It has not been run with a real send program**, only made-up ones.
- It is separate from the Hermes plugin, which doesn't start it. Its STOP list is its own. Set `stop_list` in both
  and the door also honours every STOP Gatekeeper sees.

## STOP and inbound visibility

The public `post_gateway_admission` hook supplies authorized, routed-profile,
normalized `platform/source/message_id/text` snapshots. Whole-text matching after
whitespace trimming is case-insensitive: `STOP` matches, `please stop later` does
not. No fuzzy, substring or language inference occurs.

On an observed STOP, Gatekeeper suppresses the sender ID and, for a DM, its chat
ID too. It consumes that admitted message silently, without sending confirmation.
A group STOP suppresses its sender, **not the entire group**. Ordinary observed
DM replies are recorded for that exact destination/thread; group replies do not
clear DM history. When message IDs are present, reply observations are deduplicated
so replaying an old inbound event cannot clear a newer outbound.

This is **not a raw all-inbound hook**: rejected, ignored, internal, paused/control,
pending-approval/clarify, running-session steering and idle slash-command traffic
may never reach it. Messages outside Hermes are invisible. Record unseen optouts
with `/gatekeeper optout` and unseen replies with `/gatekeeper reply`. A reply
never creates consent. If inbound storage/identity observation fails, the running
service latches further recognized sends blocked. Repair the records (including
any missed optout) and reload; a restart alone does not reconstruct missed events.

## Storage, failure behavior and disclosure

The public `plugins.plugin_storage.plugin_data_dir()` helper selects this plugin's
active-profile data directory; Gatekeeper does not reconstruct home from raw
`HERMES_HOME`, read credential/config files or import `hermes_cli` internals.
It creates `data.db` there with owner-only permissions (directory 0700, file 0600),
using SQLite transactions and explicitly closed connections. Permission/storage
errors fail closed. Linux/macOS only.

Each gated decision records UTC epoch time, channel, SHA-256 recipient/thread IDs,
message SHA-256, stable rule and outcome. Uninspectable calls use an unresolved
identity and hash their input envelope. An escalation (rule `unrecognized_send_tool`,
outcome `approve`) uses the same unresolved identity and hashes the tool name plus
arguments; its channel column holds the tool name when it is a well-formed name of up to
64 characters (otherwise `unrecognized_tool`), so `/gatekeeper log` shows which tool asked.
Arguments are never stored in clear. Inbound STOP decisions, consent source/date,
timezone/region, owner template variables, pending/sent/failed thread events and
inbound-event hashes are also stored. **No raw outbound/inbound message-body log
exists.** Identity columns store hashes, not raw recipient IDs. Source strings and template variables
are owner-entered plaintext and can contain sensitive content; approved templates
live in the owner's settings. Hashes are pseudonymous, not encryption or anonymity,
and short/repeated message text or addresses can be guessed. No retention pruning
is automatic; back up and retain the profile-local database according to your policy.

Send evaluation, logging and reservations share an immediate SQLite transaction,
so concurrent routine sends cannot both pass on an empty thread. A reservation
counts as ours before dispatch; it is not proof of delivery. Explicit host
`blocked`/`cancelled` outcomes with a matching tool-call ID release that reservation.
Confirmed success moves the outbound ordering boundary to observation time. Unknown,
partial, skipped, missing-ID or missing-observer results remain conservative pending
holds; an automatic inbound reply cannot unlock a still-pending send. After a true
observation failure, repair/reload is required. Normal expected rejections do not
poison service health. Decision outcomes are policy decisions, not delivery receipts
or proof that a human approved.

**No network calls, subprocesses, model calls, telemetry or background jobs are made by the
plugin itself.** It reads its settings via `ctx`, hook arguments/results/inbound snapshots in
memory, and its own persistent data. It also reads, in memory only, the script files, imported project
files, makefiles, `package.json` and piped files a command would run, which can include a settings file that a
command sources. Their content is never stored or logged. It remembers each session's folder and plain variables in memory.
It changes one thing about a call: the hash check in front of a command that runs a script. With the approval settings on it also reads the approvals
ledger, the signing key (never logged), the body files a command names (up to 4 MB each), and, for
`--chat-id` only, the member list of that chat in `~/Library/Messages/chat.db` (or
`GATEKEEPER_CHAT_DB`), read-only. Message text in that database is never read. Error messages/log lines never echo tool arguments or exception
text. It cannot repair a host that fails to load/register the plugin, intercept
unseen execution paths, or guarantee an audit write when storage itself is broken;
recognized sends are blocked in the latter case.

## Security

Report a way past a rule privately: see [SECURITY.md](SECURITY.md).

## Contributor workflow (local checkout, not the catalog install path)

From a checkout of this repository:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q -W error --tb=short
.venv/bin/python -m examples.dry_run
hermes plugins validate . --install-deps
hermes plugins doctor . --ci
```

Tests and the dry-run use invented data, temporary SQLite and synthetic public host
contexts; they never send messages. Behavior against a real Hermes host (plugin
loader, hook dispatcher, approval gate, local-session slash-command context) is
exercised separately with `hermes plugins validate`/`doctor` and the manual checks in
`docs/HOST-CONTRACTS.md`.

## Also for Claude Code

The same checks ship as a Claude Code plugin in [`claude-plugin/gatekeeper`](claude-plugin/gatekeeper). The policy engine is the same code, copied byte for byte. Claude Code has no `send_message`, so you list your MCP send tools in a small `policy.json`; a configured tool gets the full check (STOP, consent, quiet hours, threading, wording), a literal `imsg send` in `Bash` gets it too, and any other send-looking MCP tool is held for your approval. A failed check denies the call; an uncertain one is held as a permission prompt. It is separate from the Hermes plugin above and needs neither Hermes nor its data. The plugin README lists what Claude Code cannot do here, including no inbound STOP.

```sh
claude plugin marketplace add percyhendrux123-prog/hermes-gatekeeper
claude plugin install axiom-gatekeeper@deploy-axiom-gatekeeper
```

## Works with

Gatekeeper is one part of an operator layer for Hermes Agent, built by Deploy Axiom. Each plugin installs on its own and none requires another. Together they cover a working agent from first reply to finished task:

- [Standing](https://github.com/percyhendrux123-prog/hermes-standing): earned trust. A worker's proven record sets what still needs your approval, and a task is not done until a check passes.
- [Axioma](https://github.com/percyhendrux123-prog/hermes-axioma): marks the few phrases in a reply that should change your decision, and shows an advisory card before a risky call.
- [Tripwire](https://github.com/percyhendrux123-prog/hermes-tripwire): logs every refusal, so you know when an agent was told no.
- [Handydandy](https://github.com/percyhendrux123-prog/hermes-handydandy): session-size notices and structured handoffs, so long sessions stop carrying the whole chat.
- **Gatekeeper** (this plugin): owner-configured policy checks on recognized outbound messaging calls.
- [Chiron](https://github.com/percyhendrux123-prog/hermes-chiron): reads your level per topic from your own words and adjusts how the agent talks to you.
