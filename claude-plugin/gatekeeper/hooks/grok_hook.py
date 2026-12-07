#!/usr/bin/env python3
"""Grok veto/observer adapter for the installed Gatekeeper policy engine."""
import json
import os
from pathlib import Path
import re
import sys

MAX_INPUT = 4 * 1024 * 1024
EVENTS = {'PreToolUse': 'pre_tool_use', 'PostToolUse': 'post_tool_use'}
SHELL = {'Bash', 'bash', 'run_terminal_cmd', 'run_terminal_command'}
PATH_KEYS = {'target_file', 'file_path', 'path'}
GREP_KEYS = {'pattern', 'path', 'glob', 'output_mode', '-A', '-B', '-C', '-i', 'type', 'head_limit', 'offset'}
SAFE_SHELL = {'pwd', 'whoami', 'ls', 'ls -la'}
SHELL_KEYS = {'command', 'description', 'timeout', 'timeout_ms', 'is_background',
              'run_in_background', 'dangerouslyDisableSandbox'}
MCP = re.compile(r'(?:mcp__)?[A-Za-z0-9_-]+__[A-Za-z0-9_-]+')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def no_constant(_):
    raise ValueError('not JSON')


def text(value):
    return isinstance(value, str) and bool(value.strip()) and '\0' not in value


def envelope(event, kind):
    aliases = (kind, EVENTS[kind])
    if event['hookEventName'] not in aliases or event.get('hook_event_name', kind) not in aliases:
        raise ValueError('unexpected hook event')
    if event.get('toolInputTruncated', False) is not False:
        raise ValueError('truncated hook input')
    for camel, snake in [('toolName', 'tool_name'), ('toolInput', 'tool_input'), ('sessionId', 'session_id'),
                         ('toolUseId', 'tool_use_id')]:
        if event[camel] != event.get(snake, event[camel]):
            raise ValueError('conflicting aliases')
    name, args = event['toolName'], event['toolInput']
    sid, call = event['sessionId'], event['toolUseId']
    if not all(text(x) and len(x) <= 256 for x in (name, sid, call)) or not isinstance(args, dict):
        raise ValueError('unknown tool envelope')
    return name, args, sid, call


def data_dir(adapter):
    if os.environ.get('GATEKEEPER_DIR'):
        return adapter.data_dir()
    data = os.environ.get('GROK_PLUGIN_DATA') or os.environ['CLAUDE_PLUGIN_DATA']
    if not os.path.isabs(data):
        raise ValueError('not an absolute plugin data path')
    return os.path.join(os.path.realpath(data), 'gatekeeper')


def is_read(name, args):
    if name in {'read_file', 'Read'}:
        paths = PATH_KEYS & args.keys()
        return len(paths) == 1 and not args.keys() - (PATH_KEYS | {'offset', 'limit', 'pages', 'format'}) and text(args[next(iter(paths))])
    if name in {'grep', 'grep_search'}:
        return not args.keys() - GREP_KEYS and text(args.get('pattern'))
    return name == 'list_dir' and set(args) == {'target_directory'} and text(args['target_directory'])


def inspect(adapter, event, kind, directory):
    from gatekeeper.classify import terminal

    name, args, sid, call = envelope(event, kind)
    if is_read(name, args):
        return None
    policy = adapter.load_policy(directory)
    if policy.error:
        raise ValueError('invalid owner policy')
    # Do not promote arbitrary shell or opaque MCP tools to an implied non-send.
    if name in SHELL:
        command = args.get('command')
        if (not text(command) or not set(args) <= SHELL_KEYS or
                any(args.get(k, False) is not False for k in ('is_background', 'run_in_background', 'dangerouslyDisableSandbox')) or
                any(type(args[k]) is not int or args[k] <= 0 for k in ('timeout', 'timeout_ms') if k in args) or
                not isinstance(args.get('description', ''), str)):
            raise ValueError('unknown shell execution input')
        if command in SAFE_SHELL:
            return None
        if adapter.touches_records('Bash', args, directory) or not terminal({'command': command}):
            raise ValueError('not a recognized literal send')
        name, args = 'terminal', {'command': command}
    elif MCP.fullmatch(name):
        matches = [tool for tool in policy.send_tools if tool.matches(name if name.startswith('mcp__') else 'mcp__' + name)]
        if len(matches) != 1:
            raise ValueError('no unique configured MCP tool')
        name, args = 'send_message', matches[0].to_args(args)
    else:
        raise ValueError('unknown or unsupported tool')

    service = adapter._service(directory, policy, adapter.datetime.now(adapter.timezone.utc))
    context = {'session_id': sid, 'tool_call_id': call}
    if kind == 'PreToolUse':
        return service.before(name, args, **context)
    # A passive event is not a delivery receipt. Keep pending unless this exact
    # invocation has a structured, final result the underlying engine understands.
    if event.get('toolResultTruncated') is not False or event.get('isBackgrounded') is not False:
        return None
    result = event.get('toolResult')
    if isinstance(result, dict) and result == event.get('tool_response', result) and not result.get('isError'):
        if name == 'terminal' and 'exit_code' not in result and 'exitCode' in result:
            result = dict(result, exit_code=result['exitCode'])
        service.after(name, args, result=result, status='ok', **context)
        if service.unhealthy.is_set():
            adapter._latch(directory)
    return None


def main():
    # Registered for exactly two events. Never emit a veto from the passive hook.
    passive = os.environ.get('GROK_HOOK_EVENT') in ('post_tool_use', 'PostToolUse')
    try:
        root = Path(os.environ.get('GROK_PLUGIN_ROOT') or os.environ['CLAUDE_PLUGIN_ROOT']).resolve(strict=True)
        if root != Path(__file__).resolve().parents[1]:
            raise ValueError('different plugin root')
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(root / 'engine'))
        import claude_adapter as adapter
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError('oversized hook input')
        event = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
        directive = inspect(adapter, event, 'PostToolUse' if passive else 'PreToolUse', data_dir(adapter))
        if directive is None or passive:
            return 0
        reason = 'Gatekeeper: ' + ('policy denied this send.' if directive.get('action') == 'block' else
                                    'this send requires owner review outside Grok.')
    except (Exception, SystemExit):
        if passive:
            return 0
        reason = 'Gatekeeper: could not safely evaluate the tool call. Blocked.'
    print(json.dumps({'decision': 'deny', 'reason': reason}))
    return 2


if __name__ == '__main__':
    sys.exit(main())
