#!/usr/bin/env python3
"""Grok veto/observer adapter for the installed Gatekeeper policy engine."""
import ast
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys

MAX_INPUT = 4 * 1024 * 1024
EVENTS = {'PreToolUse': 'pre_tool_use', 'PostToolUse': 'post_tool_use'}
SHELL = {'Bash', 'bash', 'run_terminal_cmd', 'run_terminal_command'}
PATH_KEYS = {'target_file', 'file_path', 'path'}
GREP_KEYS = {'pattern', 'path', 'glob', 'output_mode', '-A', '-B', '-C', '-i', 'type', 'head_limit', 'offset'}
SAFE_SHELL = {'pwd', 'whoami', 'ls', 'ls -la'}
FILE = r'''(?:[A-Za-z0-9_./+-]+|'[A-Za-z0-9_./+ -]+'|"[A-Za-z0-9_./+ -]+")'''
CAT = re.compile(rf'cat(?:[ \t]+{FILE})+')
GIT_STATUS = re.compile(r'git[ \t]+status(?:[ \t]+(?:-s|--short|--porcelain))?')
PYTHON_PRINT = re.compile(r'''python(?:3(?:\.\d+)?)?(?:[ \t]+-I)?[ \t]+-c[ \t]+(?:'([^']+)'|"([^"]+)")''')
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


def aliases_agree(event, camel, snake):
    return snake not in event or json.dumps(event[camel], sort_keys=True) == json.dumps(event[snake], sort_keys=True)


def envelope(event, kind):
    aliases = (kind, EVENTS[kind])
    if event['hookEventName'] not in aliases or event.get('hook_event_name', kind) not in aliases:
        raise ValueError('unexpected hook event')
    if event.get('toolInputTruncated') is not False or event.get('tool_input_truncated', False) is not False:
        raise ValueError('input completeness not established')
    for camel, snake in [('toolName', 'tool_name'), ('toolInput', 'tool_input'), ('sessionId', 'session_id'),
                         ('toolUseId', 'tool_use_id'), ('workspaceRoot', 'workspace_root')]:
        if not aliases_agree(event, camel, snake):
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


def is_local_shell(command, cwd, directory):
    # Positive argv shapes, not a denylist of known network clients. Never
    # classify shell syntax or arbitrary Python source as an ordinary read.
    if len(command) > 4096 or re.search(r'[\r\n\\$`!]', command):
        return False
    command = command.strip(' \t')
    if command in SAFE_SHELL or GIT_STATUS.fullmatch(command):
        return True
    if CAT.fullmatch(command):
        files = shlex.split(command)[1:]
        if files[0] == '--':
            files = files[1:]
        if not files or any(not path.strip() or path.startswith('-') for path in files):
            return False
        protected = Path(directory).resolve()
        for name in files:
            path = Path(name)
            if not path.is_absolute():
                if not text(cwd) or not os.path.isabs(cwd):
                    return False
                path = Path(cwd) / path
            if path.is_relative_to(protected) or not owner_file(path):
                return False
        return True
    match = PYTHON_PRINT.fullmatch(command)
    if not match:
        return False
    expr = ast.parse(match[1] or match[2], mode='eval').body
    return (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == 'print'
            and not expr.keywords and all(isinstance(arg, ast.Constant) for arg in expr.args))


def owner_file(path):
    if path.resolve(strict=True) != path:
        return False
    info = path.lstat()
    owners = (0, os.geteuid())
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022:
        return False
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners:
            return False
        # A root-owned sticky ancestor (e.g. /tmp) cannot be used by a third
        # party to replace the verified owner/root-owned entry below it.
        if info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
            return False
    return True


def trusted_send_executable(command):
    # Absolute, canonical argv[0] only: never infer identity from a basename,
    # PATH lookup, or a caller-selected cwd. The owner controls these locations.
    program = shlex.split(command)[0]
    trusted = os.environ.get('GATEKEEPER_GROK_SEND_EXECUTABLES', '').split(os.pathsep)
    path = Path(program)
    return (path.is_absolute() and program in trusted and str(path) == program
            and owner_file(path) and os.access(path, os.X_OK))


def inspect(adapter, event, kind, directory):
    from gatekeeper.classify import terminal

    name, args, sid, call = envelope(event, kind)
    if is_read(name, args):
        return None
    policy = adapter.load_policy(directory)
    if policy.error:
        raise ValueError('invalid owner policy')
    if name in SHELL:
        command = args.get('command')
        if (not text(command) or not set(args) <= SHELL_KEYS or
                any(args.get(k, False) is not False for k in ('is_background', 'run_in_background', 'dangerouslyDisableSandbox')) or
                any(type(args[k]) is not int or args[k] <= 0 for k in ('timeout', 'timeout_ms') if k in args) or
                not isinstance(args.get('description', ''), str)):
            raise ValueError('unknown shell execution input')
        if adapter.touches_records('Bash', args, directory):
            raise ValueError('owner records')
        if is_local_shell(command, event.get('cwd'), directory):
            return None
        if not trusted_send_executable(command) or not terminal({'command': command}):
            raise ValueError('untrusted executable or unrecognized shell form')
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
    if (event.get('toolResultTruncated') is not False or event.get('tool_result_truncated', False) is not False
            or event.get('isBackgrounded') is not False or event.get('is_backgrounded', False) is not False):
        return None
    result = event.get('toolResult')
    if (isinstance(result, dict) and all(aliases_agree(event, 'toolResult', alias) for alias in ('tool_result', 'tool_response'))
            and not result.get('isError')):
        if name == 'terminal':
            codes = [result[key] for key in ('exit_code', 'exitCode') if key in result]
            if not codes or any(type(code) is not int or code != codes[0] for code in codes):
                return None
            result = dict(result, exit_code=codes[0])
        service.after(name, args, result=result, status='ok', **context)
        if service.unhealthy.is_set():
            adapter._latch(directory)
    return None


def main(kind):
    passive = kind == 'PostToolUse'
    try:
        if os.environ.get('GROK_HOOK_EVENT', EVENTS[kind]) not in (kind, EVENTS[kind]):
            raise ValueError('unexpected hook environment')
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
        directive = inspect(adapter, event, kind, data_dir(adapter))
        if directive is None or passive:
            return 0
        reason = 'Gatekeeper: ' + ('policy denied this send.' if directive.get('action') == 'block' else
                                    'this send requires owner review outside Grok.')
    except (Exception, SystemExit):
        if passive:
            print('Gatekeeper: could not verify the Grok observation.', file=sys.stderr)
            return 1  # observation error, never a policy veto
        reason = 'Gatekeeper: could not safely evaluate the tool call. Blocked.'
    print(json.dumps({'decision': 'deny', 'reason': reason}))
    return 2


if __name__ == '__main__':
    sys.exit(main('PreToolUse'))
