import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from git_security_gate.cli import main
from git_security_gate.core import Finding, GateError, ScanResult, load_policy, scan_revision
from git_security_gate import scanners


def run_git(repo, *args, check=True, env=None):
    return subprocess.run(['git', '-C', str(repo), *args], check=check, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


class RepositoryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        run_git(self.repo, 'init', '-q')
        run_git(self.repo, 'config', 'user.email', 'test@example.invalid')
        run_git(self.repo, 'config', 'user.name', 'Test')

    def commit(self, name, content):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        run_git(self.repo, 'add', '.')
        run_git(self.repo, 'commit', '-qm', 'test')
        return run_git(self.repo, 'rev-parse', 'HEAD').stdout.decode().strip()


class PolicyTests(RepositoryTest):
    def test_defaults_and_invalid_policy(self):
        self.assertEqual(load_policy(self.repo)['semgrep_configs'], ['p/ci'])
        with self.assertRaises(GateError):
            load_policy(self.repo, self.repo / 'missing.json')
        for value in ([], {'custom_rules': []}, {'exclude': '*'}, {'semgrep_configs': []}, {'semgrep_configs': [3]}, {'timeout_seconds': True}, {'max_file_bytes': 0}):
            with self.subTest(value=value):
                (self.repo / '.security-gate.json').write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaises(GateError):
                    load_policy(self.repo)
        (self.repo / '.security-gate.json').write_text('{', encoding='utf-8')
        with self.assertRaises(GateError):
            load_policy(self.repo)

    def test_committed_snapshot_and_policy(self):
        self.commit('.security-gate.json', json.dumps({'semgrep_configs': ['rules.yml']}))
        sha = self.commit('app.py', 'eval(value)\n')
        (self.repo / 'app.py').write_text('print(1)\n', encoding='utf-8')
        (self.repo / '.security-gate.json').write_text('invalid', encoding='utf-8')
        def inspect(snapshot, temp, policy, executable):
            self.assertEqual((snapshot / 'app.py').read_text(), 'eval(value)\n')
            self.assertEqual(policy['semgrep_configs'], ['rules.yml'])
            return [], []
        with patch.object(scanners, 'scan_gitleaks', return_value=([], [])), patch.object(scanners, 'scan_semgrep', side_effect=inspect):
            self.assertEqual(scan_revision(self.repo, sha).exit_code, 0)

    def test_scanner_failure_still_runs_other_scanner(self):
        sha = self.commit('app.py', 'print(1)\n')
        with patch.object(scanners, 'scan_gitleaks', side_effect=GateError('timed out')), patch.object(scanners, 'scan_semgrep', return_value=([], [])) as second:
            self.assertEqual(scan_revision(self.repo, sha).exit_code, 2)
        second.assert_called_once()


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.snapshot = self.root / 'snapshot'
        self.snapshot.mkdir()
        self.policy = {'semgrep_configs': ['rules.yml'], 'exclude': [], 'max_file_bytes': 10000, 'timeout_seconds': 5}

    def gitleaks(self, data, code):
        def fake(command, cwd, timeout):
            (self.root / 'gitleaks.json').write_text(json.dumps(data), encoding='utf-8')
            return subprocess.CompletedProcess(command, code, b'', b'private stderr')
        with patch.object(scanners, 'check_version'), patch.object(scanners, 'run', side_effect=fake):
            return scanners.scan_gitleaks(self.root, 'a'*40, self.snapshot, self.root, self.policy, 'gitleaks')

    def semgrep(self, data, code):
        with patch.object(scanners, 'check_version'), patch.object(scanners, 'run', return_value=subprocess.CompletedProcess([], code, json.dumps(data).encode(), b'private stderr')):
            return scanners.scan_semgrep(self.snapshot, self.root, self.policy, 'semgrep')

    def test_findings_do_not_leak_secret_source_or_messages(self):
        findings, _ = self.gitleaks([{'RuleID': 'github-pat', 'File': 'app.env', 'StartLine': 2, 'Commit': 'a'*40, 'Secret': 'private-token', 'Match': 'private-token', 'Description': 'private-token'}], 1)
        self.assertEqual(findings[0].rule_id, 'github-pat')
        self.assertNotIn('private-token', repr(findings))
        findings, _ = self.semgrep({'results': [{'check_id': 'eval', 'path': str(self.snapshot / 'app.py'), 'start': {'line': 4}, 'extra': {'lines': 'private-source', 'message': 'private-source'}}], 'errors': []}, 1)
        self.assertEqual(findings[0].path, 'app.py')
        self.assertNotIn('private-source', repr(findings))

    def test_malformed_reports_and_failures(self):
        for data, code in (({}, 0), ([{}], 1), ([], 1), ([], 2), ([{'RuleID': 'bad rule'}], 1)):
            with self.subTest(scanner='gitleaks', data=data, code=code), self.assertRaises(GateError):
                self.gitleaks(data, code)
        for data, code in (([], 0), ({}, 0), ({'results': []}, 1), ({'results': [], 'errors': [{}]}, 0), ({'results': [{}]}, 1), ({'results': []}, 2)):
            with self.subTest(scanner='semgrep', data=data, code=code), self.assertRaises(GateError):
                self.semgrep(data, code)
        self.assertEqual(self.gitleaks([], 0), ([], []))
        self.assertEqual(self.semgrep({'results': [], 'errors': []}, 0), ([], []))

    def test_missing_report_invalid_json_and_outside_path(self):
        with patch.object(scanners, 'check_version'), patch.object(scanners, 'run', return_value=subprocess.CompletedProcess([], 0, b'not-json', b'secret')):
            with self.assertRaises(GateError):
                scanners.scan_gitleaks(self.root, 'a'*40, self.snapshot, self.root, self.policy, 'gitleaks')
            with self.assertRaises(GateError):
                scanners.scan_semgrep(self.snapshot, self.root, self.policy, 'semgrep')
        with self.assertRaises(GateError):
            self.semgrep({'results': [{'check_id': 'eval', 'path': str(self.root / 'outside.py'), 'start': {'line': 1}}]}, 1)

    def test_missing_executable_timeout_and_start_failure(self):
        with patch.object(scanners.shutil, 'which', return_value=None), self.assertRaises(GateError):
            scanners.run(['missing'], self.root, 1)
        for error in (subprocess.TimeoutExpired('scanner', 1), OSError('private detail')):
            with patch.object(scanners.shutil, 'which', return_value='scanner'), patch.object(scanners, '_run_bounded', side_effect=error), self.assertRaises(GateError) as caught:
                scanners.run(['scanner'], self.root, 1)
            self.assertNotIn('private detail', str(caught.exception))

    def test_pinned_versions(self):
        for version in (b'1.188.01', b'1.187.0', b'invalid'):
            with patch.object(scanners, 'run', return_value=subprocess.CompletedProcess([], 0, version, b'')), self.assertRaises(GateError):
                scanners.check_version('semgrep', 'semgrep', '1.188.0', self.root)

    def test_semgrep_timeout_advice_is_sanitized_and_config_specific(self):
        for local in (False, True):
            if local:
                (self.snapshot / 'rules.yml').write_text('rules: []', encoding='utf-8')
            error = GateError('Scanner timed out')
            error.__cause__ = subprocess.TimeoutExpired('private-command', 5, output=b'private-source')
            with patch.object(scanners, 'check_version'), patch.object(scanners, 'run', side_effect=error):
                with self.assertRaises(GateError) as caught:
                    scanners.scan_semgrep(self.snapshot, self.root, self.policy, 'semgrep')
            message = str(caught.exception)
            self.assertIn('timeout_seconds (5s)', message)
            self.assertIn('push remains blocked', message)
            self.assertNotIn('private', message)
            self.assertIn('local rule performance' if local else 'registry/network access', message)

    def test_semgrep_preserves_non_timeout_failure(self):
        error = GateError('Scanner executable not found')
        with patch.object(scanners, 'check_version'), patch.object(scanners, 'run', side_effect=error):
            with self.assertRaises(GateError) as caught:
                scanners.scan_semgrep(self.snapshot, self.root, self.policy, 'semgrep')
        self.assertIs(caught.exception, error)

    def test_semgrep_anchors_project_to_exported_snapshot(self):
        with patch.object(scanners, 'check_version'), patch.object(scanners, 'run',
                return_value=subprocess.CompletedProcess([], 0, b'{"results": [], "errors": []}', b'')) as execute:
            scanners.scan_semgrep(self.snapshot, self.root, self.policy, 'semgrep')
        command = execute.call_args.args[0]
        self.assertEqual(command[command.index('--project-root') + 1], str(self.snapshot))

    def test_windows_timeout_kills_exact_child_tree_and_bounds_pipe_drain(self):
        process = MagicMock(pid=12345)
        process.communicate.side_effect = subprocess.TimeoutExpired('private', 1)
        with patch.object(scanners, '_IS_WINDOWS', True), \
             patch.object(scanners.subprocess, 'Popen', return_value=process), \
             patch.object(scanners.subprocess, 'run') as cleanup:
            with self.assertRaises(subprocess.TimeoutExpired):
                scanners._run_bounded(['scanner'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1)
        self.assertEqual(cleanup.call_args.args[0][-4:], ['/PID', '12345', '/T', '/F'])
        self.assertEqual(cleanup.call_args.kwargs['timeout'], 5)
        process.kill.assert_called_once()
        self.assertEqual([call.kwargs['timeout'] for call in process.communicate.call_args_list], [1, 5])


class CliTests(RepositoryTest):
    def invoke(self, args, stdin=''):
        output, errors = io.StringIO(), io.StringIO()
        with patch('sys.stdin', io.StringIO(stdin)), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = main([*args, '--repo', str(self.repo)])
        return code, output.getvalue(), errors.getvalue()

    def test_all_refs_deduplicated_and_deletions_skipped(self):
        a, b, zero = 'a'*40, 'b'*40, '0'*40
        lines = ''.join(f'refs/heads/{name} {sha} refs/heads/{name} {zero}\n' for name, sha in (('a', a), ('b', b), ('duplicate', a), ('deleted', zero)))
        with patch('git_security_gate.cli.scan_revision', side_effect=[GateError('failed'), ScanResult(b)]) as scanner:
            code, output, _ = self.invoke(['pre-push', '--format', 'json'], lines)
        self.assertEqual(code, 2)
        self.assertEqual([call.args[1] for call in scanner.call_args_list], [a, b])
        self.assertEqual(len(json.loads(output)['scans']), 2)

    def test_deletion_only_and_malformed_input(self):
        with patch('git_security_gate.cli.scan_revision') as scanner:
            self.assertEqual(self.invoke(['pre-push'], f'delete {"0"*40} remote {"a"*40}\n')[0], 0)
            self.assertEqual(self.invoke(['pre-push'], 'bad input\n')[0], 2)
            self.assertEqual(self.invoke(['pre-push'], 'local not-sha remote sha\n')[0], 2)
        scanner.assert_not_called()

    def test_cli_json_findings_and_failure(self):
        finding = Finding('semgrep', 'eval', 'error', 'app.py', 1, 'Review')
        with patch('git_security_gate.cli.scan_revision', return_value=ScanResult('a'*40, [finding])):
            code, output, _ = self.invoke(['check', '--format', 'json'])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)['scans'][0]['findings'][0]['rule_id'], 'eval')
        with patch('git_security_gate.cli.scan_revision', side_effect=GateError('unavailable')):
            self.assertEqual(self.invoke(['check', '--format', 'json'])[0], 2)

    def test_hook_never_overwrites_existing_file(self):
        with patch('git_security_gate.cli.shutil.which', return_value=sys.executable):
            self.assertEqual(self.invoke(['install-hook'])[0], 0)
        hook = self.repo / '.git' / 'hooks' / 'pre-push'
        original = hook.read_bytes()
        self.assertIn(b'git_security_gate', original)
        self.assertEqual(self.invoke(['install-hook'])[0], 2)
        self.assertEqual(hook.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
