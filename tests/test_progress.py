"""Progress UI and callbacks use fake streams and local scanner substitutes."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import threading
import unittest
from unittest.mock import patch

from git_security_gate import core, dependencies, reporting, scanners
from git_security_gate.cli import main
from git_security_gate.core import GateError, ScanResult
from git_security_gate.progress import ScanProgress


TIMEOUT = 3
NAMES = ('gitleaks', 'semgrep', 'trivy')
ANSI = re.compile(r'\x1b\[[0-9;]*m')


class Stream(io.StringIO):
    def __init__(self, tty=False):
        super().__init__()
        self.tty = tty

    def isatty(self):
        return self.tty


class ProgressCallbackTests(unittest.TestCase):
    def scan_with(self, worker, callback):
        def export(repo, sha, snapshot):
            (snapshot / 'app.py').write_text('print(value)\n', encoding='utf-8')

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(core, 'resolve_revision', return_value='a' * 40))
            stack.enter_context(patch.object(core, 'git', return_value=b'false'))
            stack.enter_context(patch.object(core, 'materialize', side_effect=export))
            stack.enter_context(patch.object(scanners, 'scan_gitleaks',
                side_effect=lambda *args: worker('gitleaks')))
            stack.enter_context(patch.object(scanners, 'scan_semgrep',
                side_effect=lambda *args: worker('semgrep')))
            stack.enter_context(patch.object(dependencies, 'scan_dependencies',
                side_effect=lambda *args: worker('trivy')))
            stack.enter_context(patch.object(reporting, 'attach_context',
                side_effect=lambda findings, *args, **kwargs: findings))
            return core.scan_revision(Path.cwd(), 'HEAD', progress=callback)

    @staticmethod
    def output(name):
        return [], {'status': 'complete'} if name == 'trivy' else []

    def test_completion_is_reported_before_slow_scanner_finishes_on_caller_thread(self):
        started = threading.Barrier(3, timeout=TIMEOUT)
        release = threading.Event()
        events = []
        caller_thread = threading.get_ident()
        callback_threads = []
        trivy_reported_while_waiting = []

        def worker(name):
            started.wait()
            if name != 'trivy' and not release.wait(TIMEOUT):
                raise GateError('test synchronization timed out')
            return self.output(name)

        def callback(stage, status):
            callback_threads.append(threading.get_ident())
            events.append((stage, status))
            if (stage, status) == ('trivy', 'done'):
                trivy_reported_while_waiting.append(not release.is_set())
                release.set()

        try:
            result = self.scan_with(worker, callback)
        finally:
            release.set()
        self.assertEqual(result.errors, [])
        self.assertEqual(trivy_reported_while_waiting, [True])
        self.assertEqual(set(callback_threads), {caller_thread})
        self.assertEqual(events[0], ('prepare', 'running'))
        for name in NAMES:
            self.assertLess(events.index(('prepare', 'done')), events.index((name, 'running')))
            self.assertLess(events.index((name, 'running')), events.index((name, 'done')))
        self.assertLess(events.index(('trivy', 'done')), events.index(('semgrep', 'done')))
        self.assertEqual(events[-1], ('report', 'done'))

    def test_ticks_redraw_while_all_scanners_are_still_busy(self):
        release = threading.Event()
        started = threading.Barrier(3, timeout=TIMEOUT)
        ticks = []

        def worker(name):
            started.wait()
            if not release.wait(TIMEOUT):
                raise GateError('test synchronization timed out')
            return self.output(name)

        def callback(stage, status):
            if (stage, status) == ('scan', 'tick'):
                ticks.append(threading.get_ident())
                release.set()

        try:
            result = self.scan_with(worker, callback)
        finally:
            release.set()
        self.assertEqual(result.errors, [])
        self.assertTrue(ticks)
        self.assertEqual(set(ticks), {threading.get_ident()})

    def test_scanner_error_is_a_stage_error_and_callback_failures_do_not_skip_scans(self):
        calls = []
        events = []

        def worker(name):
            calls.append(name)
            if name == 'semgrep':
                raise GateError('scanner unavailable')
            return self.output(name)

        def callback(stage, status):
            events.append((stage, status))
            raise RuntimeError('broken display')

        result = self.scan_with(worker, callback)
        self.assertCountEqual(calls, NAMES)
        self.assertEqual(result.errors, ['semgrep: scanner unavailable'])
        self.assertIn(('semgrep', 'error'), events)
        self.assertEqual(events[-1], ('report', 'done'))

    def test_invalid_revision_reports_prepare_error_without_starting_scanners(self):
        events = []
        with patch.object(core, 'resolve_revision', side_effect=GateError('invalid revision')), \
             patch.object(scanners, 'scan_gitleaks') as scanner:
            with self.assertRaisesRegex(GateError, 'invalid revision'):
                core.scan_revision(Path.cwd(), 'HEAD', progress=lambda *event: events.append(event))
        self.assertEqual(events, [('prepare', 'running'), ('prepare', 'error')])
        scanner.assert_not_called()


class ProgressRenderingTests(unittest.TestCase):
    def complete(self, display):
        for name in ('prepare', *NAMES, 'report'):
            display.update(name, 'running')
            display.update(name, 'done')

    def test_auto_only_draws_on_terminal_and_never_on_dumb_terminal(self):
        for tty, environment, mode, enabled, expected in (
            (False, {}, 'auto', True, False),
            (True, {}, 'auto', True, True),
            (True, {'TERM': 'dumb'}, 'auto', True, False),
            (True, {}, 'never', True, False),
            (True, {}, 'always', False, False),
        ):
            with self.subTest(tty=tty, environment=environment, mode=mode, enabled=enabled), \
                 patch('git_security_gate.progress.os.environ', environment):
                stream = Stream(tty)
                with ScanProgress(stream=stream, mode=mode, color='never', enabled=enabled) as display:
                    self.complete(display)
                self.assertEqual(bool(stream.getvalue()), expected)

    def test_forced_plain_progress_has_bar_stages_and_completion_without_pass_claim(self):
        stream = Stream()
        with ScanProgress(stream=stream, mode='always', color='never') as display:
            for name in ('prepare', *NAMES, 'report'):
                display.update(name, 'running')
                display.update(name, 'error' if name == 'semgrep' else 'done')
        rendered = stream.getvalue()
        self.assertIn('[', rendered)
        self.assertIn(']', rendered)
        self.assertIn('100%', rendered)
        self.assertIn('Scan complete', rendered)
        self.assertNotIn('pass', rendered.lower())
        self.assertNotIn('\x1b', rendered)
        self.assertTrue(rendered.endswith('\n'))
        for name in NAMES:
            self.assertIn(name.lower(), rendered.lower())

    def test_unknown_stage_and_status_cannot_leak_terminal_controls_or_source_text(self):
        stream = Stream()
        with ScanProgress(stream=stream, mode='always', color='never') as display:
            display.update('secret-source\x1b[2J\n', 'running')
            display.update('semgrep', 'secret-source\x1b[2J\n')
            self.complete(display)
        self.assertNotIn('secret-source', stream.getvalue())
        self.assertNotIn('\x1b', stream.getvalue())

    def test_exception_closes_the_line_and_marks_interruption(self):
        stream = Stream()
        with self.assertRaisesRegex(RuntimeError, 'stop'):
            with ScanProgress(stream=stream, mode='always', color='never') as display:
                display.update('semgrep', 'running')
                raise RuntimeError('stop')
        self.assertTrue(stream.getvalue().endswith('\n'))
        self.assertIn('Scan interrupted', stream.getvalue())
        self.assertNotIn('Scan complete', stream.getvalue())

    def test_elapsed_time_and_ticks_do_not_advance_completed_step_percentage(self):
        stream = Stream()
        with patch('git_security_gate.progress.time.monotonic', return_value=100.0) as clock:
            with ScanProgress(stream=stream, mode='always', color='never') as display:
                display.update('prepare', 'done')
                self.assertIn('20%', stream.getvalue().split('\r')[-1])
                clock.return_value = 107.5
                display.update('scan', 'tick')
                frame = stream.getvalue().split('\r')[-1]
                self.assertIn('20%', frame)
                self.assertIn('7.5s', frame)
                display.update('prepare', 'done')
                self.assertIn('20%', stream.getvalue().split('\r')[-1])
                display.update('gitleaks', 'done')
                display.update('semgrep', 'error')
                self.assertIn('60%', stream.getvalue().split('\r')[-1])
                display.update('trivy', 'done')
                display.update('report', 'done')
        self.assertIn('100%', stream.getvalue().split('\r')[-1])

    def test_color_sequences_remain_complete_and_visible_lines_fit_narrow_terminal(self):
        stream = Stream()
        with patch('git_security_gate.progress.shutil.get_terminal_size',
                   return_value=os.terminal_size((40, 24))), \
             patch('git_security_gate.progress.time.monotonic', return_value=100.0):
            with ScanProgress(stream=stream, mode='always', color='always') as display:
                self.complete(display)
        rendered = stream.getvalue()
        self.assertIn('\x1b[', rendered)
        plain = ANSI.sub('', rendered)
        self.assertNotIn('\x1b', plain)
        for line in re.split(r'[\r\n]', plain):
            self.assertLessEqual(len(line), 40)


class ProgressCliTests(unittest.TestCase):
    def run_cli(self, command, mode, output='text', tty=False, environment=None):
        stdout, stderr = Stream(tty), Stream(tty)
        revision = 'a' * 40
        callbacks = []

        def scan(*args, **kwargs):
            callback = kwargs.get('progress')
            callbacks.append(callback)
            if callback:
                for name in ('prepare', *NAMES, 'report'):
                    callback(name, 'running')
                    callback(name, 'done')
            return ScanResult(revision)

        stdin = io.StringIO(f'refs/heads/main {revision} refs/heads/main {"0" * 40}\n')
        with patch('git_security_gate.cli.git', return_value=str(Path.cwd()).encode()), \
             patch('git_security_gate.cli.scan_revision', side_effect=scan), \
             patch('sys.stdin', stdin), contextlib.redirect_stdout(stdout), \
             contextlib.redirect_stderr(stderr), patch('git_security_gate.progress.os.environ', environment or {}):
            code = main([command, '--progress', mode, '--format', output, '--color', 'never'])
        return code, stdout.getvalue(), stderr.getvalue(), callbacks

    def test_modes_apply_to_check_and_pre_push(self):
        for command in ('check', 'pre-push'):
            for mode, tty, environment, expected in (
                ('auto', False, {}, False),
                ('auto', True, {}, True),
                ('auto', True, {'TERM': 'dumb'}, False),
                ('always', False, {}, True),
                ('never', True, {}, False),
            ):
                with self.subTest(command=command, mode=mode, tty=tty, environment=environment):
                    code, stdout, stderr, callbacks = self.run_cli(command, mode, tty=tty, environment=environment)
                    self.assertEqual(code, 0)
                    self.assertEqual(bool(callbacks[0]), expected)
                    self.assertEqual(bool(stderr), expected)
                    self.assertNotIn('\r', stdout)
                    self.assertIn('Security gate pass:', stdout)

    def test_json_suppresses_even_forced_progress_on_terminal(self):
        for command in ('check', 'pre-push'):
            for mode in ('auto', 'always', 'never'):
                with self.subTest(command=command, mode=mode):
                    code, stdout, stderr, callbacks = self.run_cli(command, mode, 'json', tty=True)
                    self.assertEqual(code, 0)
                    self.assertEqual(json.loads(stdout)['exit_code'], 0)
                    self.assertEqual(stderr, '')
                    self.assertNotIn('\x1b', stdout)
                    self.assertNotIn('\r', stdout)
                    self.assertFalse(callbacks[0])


if __name__ == '__main__':
    unittest.main()
