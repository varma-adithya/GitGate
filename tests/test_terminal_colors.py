"""Color behavior is exercised with local streams and mocked scanners."""
import contextlib
import io
import json
import os
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from git_security_gate.cli import _report, main
from git_security_gate.core import Finding, GateError, ScanResult
from git_security_gate.terminal import TerminalColors


ANSI = re.compile(r'\x1b\[[0-9;]*m')


class Stream(io.StringIO):
    def __init__(self, tty=False):
        super().__init__()
        self.tty = tty

    def isatty(self):
        return self.tty


class TerminalColorTests(unittest.TestCase):
    def test_auto_environment_precedence(self):
        cases = [
            ({}, False, False),
            ({}, True, True),
            ({'NO_COLOR': ''}, True, False),
            ({'NO_COLOR': '1', 'FORCE_COLOR': '1'}, False, False),
            ({'TERM': 'dumb'}, True, False),
            ({'FORCE_COLOR': '1'}, False, True),
            ({'FORCE_COLOR': '0'}, False, False),
            ({'FORCE_COLOR': ''}, False, False),
        ]
        for environment, tty, expected in cases:
            with self.subTest(environment=environment, tty=tty), \
                 patch('git_security_gate.terminal.os.environ', environment), \
                 patch('git_security_gate.terminal._enable_windows_vt', return_value=True):
                self.assertEqual(TerminalColors(Stream(tty)).enabled, expected)

    def test_explicit_modes_override_environment_and_redirect(self):
        with patch('git_security_gate.terminal.os.environ', {'NO_COLOR': '1', 'TERM': 'dumb'}):
            self.assertTrue(TerminalColors(Stream(), 'always').enabled)
        with patch('git_security_gate.terminal.os.environ', {'FORCE_COLOR': '1'}):
            self.assertFalse(TerminalColors(Stream(True), 'never').enabled)

    def test_unsupported_console_falls_back_unless_color_is_forced(self):
        with patch('git_security_gate.terminal.os.environ', {}), \
             patch('git_security_gate.terminal._enable_windows_vt', return_value=False):
            self.assertFalse(TerminalColors(Stream(True)).enabled)
            self.assertTrue(TerminalColors(Stream(True), 'always').enabled)
            with patch.dict(os.environ, {'FORCE_COLOR': '1'}):
                self.assertTrue(TerminalColors(Stream(True)).enabled)

    def test_each_colored_fragment_resets_and_plain_text_is_unchanged(self):
        with patch('git_security_gate.terminal._enable_windows_vt', return_value=True):
            colored = TerminalColors(Stream(), 'always').paint('faulty code', 'highlight')
        self.assertEqual(colored, '\x1b[1;97;41mfaulty code\x1b[0m')
        self.assertEqual(TerminalColors(Stream(), 'never').paint('faulty code', 'highlight'),
                         'faulty code')


class ColoredReportingTests(unittest.TestCase):
    def fixture(self):
        finding = Finding(
            'semgrep', 'eval', 'error', 'app.py', 2, 'Untrusted input is executed',
            title='Unsafe evaluation', recommendation='Parse input as data',
            context=[{'line': 1, 'code': 'value = input()', 'highlight': False},
                     {'line': 2, 'code': 'eval(value)', 'highlight': True}])
        return [ScanResult('a' * 40, [finding]), ScanResult('b' * 40),
                ScanResult('c' * 40, errors=['scanner unavailable'])]

    def report(self, results, mode, output='text', stdout_tty=False, stderr_tty=False):
        stdout, stderr = Stream(stdout_tty), Stream(stderr_tty)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
             patch('git_security_gate.terminal.os.environ', {}), \
             patch('git_security_gate.terminal._enable_windows_vt', return_value=True):
            code = _report(results, output, color=mode)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_color_preserves_text_and_exit_codes(self):
        for results in ([], [ScanResult('pass')], self.fixture()[:1], self.fixture()):
            with self.subTest(results=results):
                plain = self.report(results, 'never')
                colored = self.report(results, 'always')
                self.assertEqual(colored[0], plain[0])
                self.assertEqual(ANSI.sub('', colored[1]), plain[1])
                self.assertEqual(ANSI.sub('', colored[2]), plain[2])
                self.assertNotIn('\x1b', plain[1] + plain[2])

    def test_faulty_line_pass_and_error_are_colored(self):
        code, stdout, stderr = self.report(self.fixture(), 'always')
        self.assertEqual(code, 2)
        line = next(line for line in stdout.splitlines() if 'eval(value)' in line)
        self.assertIn('\x1b[1;97;41m', line)
        pass_line = next(line for line in stdout.splitlines() if 'Security gate pass:' in line)
        self.assertRegex(pass_line, r'\x1b\[(?:[0-9]+;)*32m')
        self.assertRegex(stderr, r'\x1b\[(?:[0-9]+;)*31m')
        self.assertIn('scanner unavailable', ANSI.sub('', stderr))

    def test_auto_colors_each_stream_independently(self):
        for stdout_tty, stderr_tty in ((True, False), (False, True), (False, False)):
            with self.subTest(stdout_tty=stdout_tty, stderr_tty=stderr_tty):
                _, stdout, stderr = self.report(self.fixture(), 'auto',
                                                stdout_tty=stdout_tty, stderr_tty=stderr_tty)
                self.assertEqual('\x1b[' in stdout, stdout_tty)
                self.assertEqual('\x1b[' in stderr, stderr_tty)

    def test_json_is_ansi_free_even_with_always(self):
        code, stdout, stderr = self.report(self.fixture(), 'always', output='json')
        self.assertEqual(code, 2)
        self.assertNotIn('\x1b', stdout + stderr)
        self.assertEqual(stderr, '')
        self.assertEqual(json.loads(stdout)['exit_code'], 2)

    def test_cli_accepts_color_for_check_and_pre_push(self):
        revision = 'a' * 40
        for command in ('check', 'pre-push'):
            for mode in ('auto', 'always', 'never'):
                with self.subTest(command=command, mode=mode):
                    stdout, stderr = Stream(), Stream()
                    stdin = io.StringIO(f'refs/heads/main {revision} refs/heads/main {"0" * 40}\n')
                    with patch('git_security_gate.cli.git', return_value=str(Path.cwd()).encode()), \
                         patch('git_security_gate.cli.scan_revision', return_value=ScanResult(revision)) as scanner, \
                         patch('sys.stdin', stdin), contextlib.redirect_stdout(stdout), \
                         contextlib.redirect_stderr(stderr), patch('git_security_gate.terminal.os.environ', {}):
                        self.assertEqual(main([command, '--color', mode]), 0)
                    scanner.assert_called_once()
                    self.assertEqual('\x1b[' in stdout.getvalue(), mode == 'always')
                    self.assertEqual(stderr.getvalue(), '')

    def test_cli_exception_obeys_color_and_json_contract(self):
        for command in ('check', 'pre-push'):
            for mode in ('always', 'never'):
                with self.subTest(command=command, mode=mode):
                    stdout, stderr = Stream(), Stream()
                    with patch('git_security_gate.cli.git', side_effect=GateError('repository unavailable')), \
                         contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        self.assertEqual(main([command, '--color', mode]), 2)
                    self.assertEqual('\x1b[' in stderr.getvalue(), mode == 'always')
                    self.assertIn('repository unavailable', ANSI.sub('', stderr.getvalue()))
            stdout, stderr = Stream(), Stream()
            with patch('git_security_gate.cli.git', side_effect=GateError('repository unavailable')), \
                 contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(main([command, '--format', 'json', '--color', 'always']), 2)
            self.assertEqual(stderr.getvalue(), '')
            self.assertNotIn('\x1b', stdout.getvalue())
            self.assertEqual(json.loads(stdout.getvalue())['exit_code'], 2)


if __name__ == '__main__':
    unittest.main()
