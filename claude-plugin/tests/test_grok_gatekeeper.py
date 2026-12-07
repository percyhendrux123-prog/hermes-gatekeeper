import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone

PLUGIN = Path(__file__).resolve().parents[1] / 'gatekeeper'


class TestGrokGatekeeper(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.root = self.home / 'detached plugin'
        shutil.copytree(PLUGIN, self.root)
        self.data = self.home / 'plugin data'
        self.data.mkdir()
        self.state = self.data / 'gatekeeper'
        self.state.mkdir()
        self.env = {'PATH': os.defpath, 'HOME': str(self.home), 'GROK_PLUGIN_ROOT': str(self.root),
                    'GROK_PLUGIN_DATA': str(self.data)}
        self.tool = 'fake__send_sms'
        self.args = {'to': '5550100', 'body': 'Synthetic notice.'}
        now = datetime.now(timezone.utc)
        self.policy = {'settings': {'templates': ['Synthetic notice.'],
                                    'start': (now - timedelta(hours=1)).strftime('%H:%M'),
                                    'end': (now + timedelta(hours=1)).strftime('%H:%M')},
                       'send_tools': [{'tool': 'mcp__' + self.tool, 'channel': 'sms',
                                       'recipient': 'to', 'message': 'body'}]}
        self.write_policy()

    def write_policy(self):
        (self.state / 'policy.json').write_text(json.dumps(self.policy))

    def owner(self, *args):
        p = subprocess.run([sys.executable, self.root / 'scripts/gatekeeper_admin.py', *args],
                           env=dict(self.env, GATEKEEPER_DIR=str(self.state)), cwd=self.home,
                           capture_output=True, text=True, timeout=3)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

    def check(self, code, *, tool=None, args=None, post=False, raw=None, **extra):
        manifest = json.loads((self.root / '.grok-plugin/plugin.json').read_text())
        hooks = self.root / manifest['hooks']
        pascal, wire = ('PostToolUse', 'post_tool_use') if post else ('PreToolUse', 'pre_tool_use')
        [group] = json.loads(hooks.read_text())['hooks'][pascal]
        [hook] = group['hooks']
        self.assertNotIn('matcher', group)
        self.assertIs(hook.get('failClosed', False), not post)
        event = dict(hookEventName=wire, hook_event_name=pascal, sessionId='fixture',
                     cwd=str(self.home), workspaceRoot=str(self.home), toolName=tool or self.tool,
                     toolUseId='call1', toolInput=self.args if args is None else args,
                     toolInputTruncated=False)
        event.update(extra)
        p = subprocess.run([hooks.parent / hook['command']], cwd=self.home,
                           env=dict(self.env, GROK_HOOK_EVENT=wire),
                           input=json.dumps(event) if raw is None else raw, capture_output=True,
                           text=True, timeout=4)
        self.assertEqual(p.returncode, code, p.stderr)
        if code:
            self.assertEqual(json.loads(p.stdout)['decision'], 'deny')
            self.assertNotIn(self.args['body'], p.stdout)
        else:
            self.assertEqual(p.stdout, '')

    def test_fake_send_without_consent_is_denied(self):
        self.check(2)

    def test_local_read_and_safe_shell_defer(self):
        self.check(0, tool='read_file', args={'target_file': 'fixture.txt', 'offset': 1})
        self.check(0, tool='run_terminal_cmd', args={'command': 'pwd', 'timeout': 120000, 'is_background': False})
        self.check(2, tool='run_terminal_cmd', args={'command': 'pwd', 'timeout': 0})
        self.check(2, tool='read_file', args={'target_file': 'fixture.txt', 'unrecognized': True})
        self.assertFalse((self.state / 'data.db').exists())

    def test_bad_input_and_unknown_tools_deny(self):
        self.check(2, raw='[]')
        self.check(2, tool='use_tool')
        self.check(2, tool='fake__spend')
        self.check(2, tool='unrecognized')
        self.check(2, toolInputTruncated=True)
        self.check(2, tool_use_id='different')
        self.check(2, tool='bash', args={'command': 'pwd', 'different_command': 'send'})
        self.check(2, tool='bash', args={'command': 'rm fixture.txt'})
        self.check(2, tool='bash', args={'command': 'imsg send --to fixture --text "Synthetic notice." --service sms'})

    def test_bad_policy_denies_configured_tool(self):
        (self.state / 'policy.json').write_text('{bad')
        self.check(2)

    def test_pending_stays_pending_without_explicit_success(self):
        self.owner('consent', self.args['to'], 'sms', 'synthetic-form', '2026-01-01', 'UTC')
        self.check(0)
        final = {'toolResultTruncated': False, 'isBackgrounded': False}
        self.check(0, post=True, toolResult={'success': False}, **final)
        self.check(0, post=True, toolResult={'success': True}, toolResultTruncated=True, isBackgrounded=False)
        self.check(0, post=True, toolResult={'success': True}, toolUseId='another-call', **final)
        self.assertEqual(self.states(), ['pending'])
        self.check(0, post=True, toolResult={'success': True}, **final)
        self.assertEqual(self.states(), ['sent'])

    def states(self):
        with closing(sqlite3.connect(self.state / 'data.db')) as db:
            return [r[0] for r in db.execute('SELECT state FROM messages')]
