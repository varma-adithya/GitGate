"""Reporting regressions; scanner processes are replaced with local fixtures."""
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from git_security_gate.cli import _report
from git_security_gate.core import Finding, GateError, ScanResult, scan_revision
from git_security_gate.reporting import attach_context, describe


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.snapshot = Path(self.temp.name)
        self.revision = 'a' * 40

    def write(self, name, source):
        path = self.snapshot / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding='utf-8')

    def finding(self, path='app.py', line=3, **kwargs):
        return Finding('semgrep', 'python.lang.security.audit.eval-detected', 'error',
                       path, line, 'Generic scanner message', **kwargs)

    def test_known_and_unknown_rules_have_actionable_descriptions(self):
        for rule, scanner in [('python.lang.security.audit.eval-detected', 'semgrep'),
                              ('github-pat', 'gitleaks'), ('custom.local-rule', 'semgrep')]:
            with self.subTest(rule=rule):
                title, explanation, recommendation = describe(rule, scanner)
                self.assertTrue(title.strip())
                self.assertTrue(explanation.strip())
                self.assertTrue(recommendation.strip())
        title, explanation, recommendation = describe('github-pat', 'gitleaks')
        self.assertRegex((title + explanation + recommendation).lower(), 'rotat|revok')

    def test_context_masks_strings_comments_fstrings_and_long_names(self):
        long_name = 'secret_identifier_' + 'A' * 100
        secrets = ['literal-private-value', 'comment-private-value', 'fstring-private-value', long_name]
        self.write('app.py', 'value = "literal-private-value"\n'
                   '# comment-private-value\n'
                   'eval(value)\n'
                   'message = f"fstring-private-value {value}"\n'
                   f'{long_name} = value\n')
        finding = attach_context([self.finding(column=1, end_line=3, end_column=12)],
                                 self.snapshot, self.revision)[0]
        self.assertTrue(finding.context)
        serialized = json.dumps(finding.as_dict())
        for secret in secrets:
            self.assertNotIn(secret, serialized)
        self.assertIn('eval', serialized)
        self.assertTrue(finding.title)
        self.assertTrue(finding.recommendation)
        self.assertEqual(finding.commit, self.revision)

    def test_multiline_string_contents_never_escape_redaction(self):
        self.write('app.py', 'value = """first-private-line\n'
                   'second-private-line\n'
                   'third-private-line"""\n'
                   'eval(value)\n')
        finding = attach_context([self.finding(line=4)], self.snapshot, self.revision)[0]
        self.assertTrue(finding.context)
        serialized = json.dumps(finding.context)
        for secret in ('first-private-line', 'second-private-line', 'third-private-line'):
            self.assertNotIn(secret, serialized)

    def test_context_preserves_line_numbers_and_caps_long_finding_ranges(self):
        self.write('app.py', ''.join(f'value_{number} = input()\n' for number in range(1, 31)))
        finding = attach_context([self.finding(line=10, end_line=29)],
                                 self.snapshot, self.revision)[0]
        self.assertEqual([row['line'] for row in finding.context], list(range(8, 17)))
        self.assertEqual([row['line'] for row in finding.context if row['highlight']], list(range(10, 15)))
        self.assertIn('value_10', next(row['code'] for row in finding.context if row['line'] == 10))

    def test_tokenization_failure_after_finding_discards_entire_preview(self):
        self.write('app.py', 'eval(value)\n' + 'value = """private-unterminated-multiline\n')
        finding = attach_context([self.finding(line=1)], self.snapshot, self.revision)[0]
        self.assertEqual(finding.context, [])
        self.assertNotIn('private-unterminated-multiline', json.dumps(finding.as_dict()))

    def test_unsafe_or_unparseable_sources_have_no_context(self):
        self.write('app.txt', 'eval(value)\n')
        self.write('broken.py', 'value = "unterminated-private-value\n')
        self.write('syntax.py', 'def broken(:\n    eval(value)\n')
        self.write('tokenizable.py', 'def broken\n    eval(value)\n')
        for path in ['broken.py', 'syntax.py', 'tokenizable.py', '../outside.py', '/outside.py', 'missing.py']:
            with self.subTest(path=path):
                finding = attach_context([self.finding(path=path, line=1)], self.snapshot, self.revision)[0]
                self.assertEqual(finding.context, [])
                self.assertTrue(finding.title)
                self.assertTrue(finding.recommendation)
        text_finding = attach_context([self.finding(path='app.txt', line=1)], self.snapshot, self.revision)[0]
        self.assertIn('eval(value)', json.dumps(text_finding.context))

    def test_context_can_be_disabled_without_losing_guidance(self):
        self.write('app.py', 'eval(value)\n')
        finding = attach_context([self.finding(line=1)], self.snapshot, self.revision,
                                 allow_context=False)[0]
        self.assertEqual(finding.context, [])
        self.assertTrue(finding.title)
        self.assertTrue(finding.recommendation)

    def test_secret_history_keeps_safe_current_context_without_reading_wrong_revision(self):
        self.write('app.py', 'secret = "historical-private-value"\n\neval(value)\n')
        historical = 'b' * 40
        secret = Finding('gitleaks', 'github-pat', 'error', 'app.py', 1,
                         'Potential secret', commit=historical)
        findings = attach_context([self.finding(), secret], self.snapshot, self.revision)
        self.assertTrue(findings[0].context)
        self.assertEqual(findings[1].context, [])  # No repository provided to read the historical commit.
        self.assertTrue(findings[1].context_note)
        self.assertEqual(findings[1].commit, historical)
        self.assertTrue(findings[1].recommendation)
        self.assertNotIn('historical-private-value', json.dumps([f.as_dict() for f in findings]))

    def test_cli_renders_location_fix_and_highlighted_original_line(self):
        self.write('app.py', 'value = input()\n\neval(value)\n')
        finding = attach_context([self.finding(column=1, end_line=3, end_column=12)],
                                 self.snapshot, self.revision)[0]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = _report([ScanResult(self.revision, [finding])], 'text')
        rendered = output.getvalue()
        self.assertEqual(code, 1)
        self.assertIn('app.py:3:1', rendered)
        self.assertIn(finding.title, rendered)
        self.assertIn(finding.recommendation, rendered)
        self.assertRegex(rendered, r'(?im)^\s*Fix:')
        self.assertRegex(rendered, r'(?m)^\s*>\s*3\s*[|:]?\s*eval\(value\)')
        self.assertIn(self.revision[:12], rendered)

    def test_json_preserves_schema_and_adds_finding_metadata(self):
        self.write('app.py', 'eval(value)\n')
        finding = attach_context([self.finding(line=1, column=1, end_line=1, end_column=12)],
                                 self.snapshot, self.revision)[0]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(_report([ScanResult(self.revision, [finding])], 'json'), 1)
        document = json.loads(output.getvalue())
        self.assertEqual(document['schema_version'], 1)
        self.assertEqual(document['exit_code'], 1)
        scan = document['scans'][0]
        self.assertEqual(scan['revision'], self.revision)
        self.assertEqual(scan['status'], 'fail')
        item = scan['findings'][0]
        for key in ('scanner', 'rule_id', 'severity', 'path', 'line', 'message', 'commit',
                    'title', 'recommendation', 'end_line', 'column', 'end_column', 'context'):
            self.assertIn(key, item)
        self.assertEqual(item['column'], 1)
        self.assertEqual(item['end_line'], 1)
        self.assertTrue(item['context'])


class CommittedContextTests(unittest.TestCase):
    def test_scan_context_comes_from_requested_commit(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)

            def git(*args):
                proc = subprocess.run(['git', '-C', str(repo), *args],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors='replace'))
                return proc.stdout.decode().strip()

            git('init', '-q')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'user.name', 'Test')
            (repo / 'app.py').write_text('committed_value = input()\neval(committed_value)\n', encoding='utf-8')
            git('add', 'app.py')
            git('commit', '-qm', 'fixture')
            revision = git('rev-parse', 'HEAD')
            (repo / 'app.py').write_text('working_tree_private_identifier = input()\n', encoding='utf-8')
            finding = Finding('semgrep', 'eval', 'error', 'app.py', 2, 'Review')
            with patch('git_security_gate.scanners.scan_gitleaks', return_value=([], [])), \
                 patch('git_security_gate.scanners.scan_semgrep', return_value=([finding], [])):
                result = scan_revision(repo, revision)
            self.assertEqual(result.exit_code, 1)
            self.assertTrue(result.findings[0].context)
            serialized = json.dumps(result.as_dict())
            self.assertIn('eval(committed_value)', serialized)
            self.assertNotIn('working_tree_private_identifier', serialized)
            self.assertEqual(result.findings[0].commit, revision)
            with patch('git_security_gate.scanners.scan_gitleaks', side_effect=GateError('Incomplete secret scan')), \
                 patch('git_security_gate.scanners.scan_semgrep', return_value=([finding], [])):
                incomplete = scan_revision(repo, revision)
            self.assertEqual(incomplete.exit_code, 2)
            self.assertEqual(incomplete.findings[0].context, [])
            self.assertTrue(incomplete.findings[0].title)
            self.assertTrue(incomplete.findings[0].recommendation)


if __name__ == '__main__':
    unittest.main()
