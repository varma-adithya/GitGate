"""Opt-in tests against the pinned real scanners; no network rules are used."""
import contextlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from git_security_gate.cli import main
from git_security_gate.core import scan_revision
from git_security_gate.scanners import scan_semgrep
from test_gate import RepositoryTest, run_git


@unittest.skipUnless(os.environ.get('RUN_SCANNER_TESTS') == '1', 'set RUN_SCANNER_TESTS=1 to run real scanners')
class RealScannerTests(RepositoryTest):
    def setUp(self):
        super().setUp()
        self.gitleaks = os.environ.get('GITLEAKS_BIN') or shutil.which('gitleaks')
        self.semgrep = os.environ.get('SEMGREP_BIN') or shutil.which('semgrep')
        self.trivy = os.environ.get('TRIVY_BIN') or shutil.which('trivy')
        if not self.gitleaks or not self.semgrep or not self.trivy:
            self.fail('RUN_SCANNER_TESTS=1 requires GITLEAKS_BIN/SEMGREP_BIN/TRIVY_BIN or all executables on PATH')
        self.commit('.security-gate.json', json.dumps({'semgrep_configs': ['security-rules.yml'], 'timeout_seconds': 120}))
        self.commit('security-rules.yml', 'rules:\n  - id: test-eval\n    languages: [python]\n    severity: ERROR\n    message: Avoid eval\n    pattern: eval(...)\n')
        self.clean = self.commit('app.py', 'print("clean")\n')

    def scan(self, sha='HEAD'):
        return scan_revision(self.repo, sha, gitleaks=self.gitleaks, semgrep=self.semgrep, trivy=self.trivy)

    def assert_status(self, result, expected):
        self.assertEqual(result.exit_code, expected, result.as_dict())

    def test_clean_and_code_failure_then_fix(self):
        self.assert_status(self.scan(), 0)
        bad = self.commit('app.py', 'eval(input())\n')
        result = self.scan(bad)
        self.assert_status(result, 1)
        self.assertTrue(any(f.scanner == 'semgrep' and f.rule_id == 'test-eval' for f in result.findings))
        # Working-tree fixes must not change the committed result.
        (self.repo / 'app.py').write_text('print("fixed")\n', encoding='utf-8')
        self.assert_status(self.scan(bad), 1)
        self.commit('app.py', 'print("fixed")\n')
        self.assert_status(self.scan(), 0)

    def test_secret_remains_in_history_and_explicit_allowlist(self):
        # Synthetic, randomly generated fixture: no live credential is used.
        token = 'ghp_' + ''.join(secrets.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(36))
        self.commit('fixture.env', 'TOKEN=' + token + '\n')
        result = self.scan()
        self.assert_status(result, 1)
        self.assertTrue(any(f.scanner == 'gitleaks' for f in result.findings))
        self.assertNotIn(token, json.dumps(result.as_dict()))
        self.commit('fixture.env', 'TOKEN=removed\n')
        result = self.scan()
        self.assert_status(result, 1)
        self.assertNotIn(token, repr(result))
        self.commit('.gitleaks.toml', '[extend]\nuseDefault = true\n\n[allowlist]\ndescription = "Synthetic test fixture only"\npaths = [\'\'\'^fixture\\.env$\'\'\']\n')
        self.assert_status(self.scan(), 0)

    def test_snapshot_exclusions_do_not_depend_on_parent_repository(self):
        # A user may put TEMP inside a checkout. Its parent Git root must not
        # change the meaning of the exported snapshot's relative exclusions.
        snapshot = self.repo / 'temporary-export'
        (snapshot / 'rules').mkdir(parents=True)
        (snapshot / 'rules.yml').write_text(
            'rules:\n  - id: isolated-eval\n    languages: [python]\n'
            '    severity: ERROR\n    message: Avoid eval\n    pattern: eval(...)\n',
            encoding='utf-8')
        (snapshot / 'rules/fixture.py').write_text('eval(fixture_value)\n', encoding='utf-8')
        (snapshot / 'app.py').write_text('eval(user_value)\n', encoding='utf-8')
        runtime = self.repo / 'scanner-runtime'
        runtime.mkdir()
        policy = {'semgrep_configs': ['rules.yml'], 'exclude': ['rules/fixture.py'],
                  'max_file_bytes': 10000, 'timeout_seconds': 120}
        findings, _ = scan_semgrep(snapshot, runtime, policy, self.semgrep)
        self.assertEqual([(f.path, f.rule_id) for f in findings], [('app.py', 'isolated-eval')])

    def test_real_installed_pre_push_blocks_then_allows(self):
        remote = self.repo / 'remote.git'
        run_git(self.repo, 'init', '--bare', str(remote))
        run_git(self.repo, 'remote', 'add', 'origin', str(remote))
        # Keep the nested bare repository out of the source snapshot.
        self.commit('.gitignore', 'remote.git/\n')
        with contextlib.redirect_stdout(io.StringIO()):
            code = main(['install-hook', '--repo', str(self.repo), '--gitleaks', self.gitleaks, '--semgrep', self.semgrep, '--trivy', self.trivy])
        self.assertEqual(code, 0)
        self.commit('app.py', 'eval(input())\n')
        env = os.environ.copy()
        env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1] / 'src')
        blocked = run_git(self.repo, 'push', 'origin', 'HEAD:refs/heads/main', check=False, env=env)
        self.assertNotEqual(blocked.returncode, 0, blocked.stdout.decode(errors='replace'))
        self.assertIn('test-eval', blocked.stdout.decode(errors='replace') + blocked.stderr.decode(errors='replace'))
        self.assertNotEqual(run_git(remote, 'rev-parse', '--verify', 'refs/heads/main', check=False).returncode, 0)
        fixed = self.commit('app.py', 'print("fixed")\n')
        pushed = run_git(self.repo, 'push', 'origin', 'HEAD:refs/heads/main', check=False, env=env)
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode(errors='replace') + pushed.stderr.decode(errors='replace'))
        self.assertEqual(run_git(remote, 'rev-parse', 'refs/heads/main').stdout.decode().strip(), fixed)


if __name__ == '__main__':
    unittest.main()
