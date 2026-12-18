"""Safe source previews for every scanner, using only local fixture files."""
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from git_security_gate.cli import _report
from git_security_gate.core import Finding, ScanResult
from git_security_gate.reporting import attach_context


class AllContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.snapshot = Path(self.temp.name)
        self.revision = 'a' * 40

    def write(self, name, content):
        path = self.snapshot / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        return path

    def enrich(self, scanner='semgrep', path='app.js', line=1, **kwargs):
        finding = Finding(scanner, 'fixture-rule', 'high', path, line,
                          'Review this finding', **kwargs)
        return attach_context([finding], self.snapshot, self.revision)[0]

    def assert_hidden(self, finding, *values):
        serialized = json.dumps(finding.as_dict())
        for value in values:
            self.assertNotIn(value, serialized)

    def test_javascript_preview_masks_all_literals_comments_and_long_tokens(self):
        token = 'private_identifier_' + 'X' * 80
        self.write('app.js', 'const input = "private-double-quoted";\n'
                   "const other = 'private-single-quoted'; // private-line-comment\n"
                   'eval(input);\n'
                   'const template = `private-template ${input}`;\n'
                   f'/* private-block-comment */ const {token} = input;\n')
        finding = self.enrich(line=3)
        self.assertTrue(finding.context)
        self.assertIn('eval(input)', json.dumps(finding.context))
        self.assert_hidden(finding, 'private-double-quoted', 'private-single-quoted',
                           'private-line-comment', 'private-template',
                           'private-block-comment', token)
        self.assertEqual([row['line'] for row in finding.context if row['highlight']], [3])

    def test_multiline_javascript_comments_and_templates_remain_masked(self):
        self.write('app.js', '/* first-private-comment\nsecond-private-comment */\n'
                   'const template = `first-private-template\nsecond-private-template`;\n'
                   'eval(input);\n')
        finding = self.enrich(line=5)
        self.assertTrue(finding.context)
        self.assert_hidden(finding, 'second-private-comment', 'first-private-template',
                           'second-private-template')

    def test_context_keeps_exact_numbers_and_bounded_highlights_and_width(self):
        self.write('app.js', ''.join(f'const value_{n} = input;\n' for n in range(1, 31)))
        finding = self.enrich(line=10, end_line=29)
        self.assertEqual([row['line'] for row in finding.context], list(range(8, 17)))
        self.assertEqual([row['line'] for row in finding.context if row['highlight']],
                         list(range(10, 15)))
        self.assertIn('value_10', next(row['code'] for row in finding.context if row['line'] == 10))
        self.write('wide.js', 'eval(input);' + ' + input' * 100 + '\n')
        wide = self.enrich(path='wide.js')
        self.assertTrue(wide.context)
        self.assertTrue(all(len(row['code']) <= 240 for row in wide.context))

    def test_dependency_findings_keep_locations_and_metadata_without_source(self):
        cases = [
            ('requirements.txt', '# private-neighbor-comment\nrequests==2.19.1 # private-inline-comment\n'
             '--index-url https://private-user:private-password@example.invalid/simple\n', 2, 'pip'),
            ('package-lock.json', '{\n  "packages": {\n    "node_modules/requests": {\n'
             '      "version": "2.19.1",\n'
             '      "resolved": "https://private-user:private-password@example.invalid/package",\n'
             '      "integrity": "private-integrity-value"\n    }\n  }\n}\n', 4, 'npm'),
            ('poetry.lock', '[[package]]\nname = "requests"\nversion = "2.19.1"\n'
             'description = "private-description"\n'
             'files = [{file = "private-wheel", hash = "private-hash"}]\n', 3, 'poetry'),
        ]
        for path, content, line, ecosystem in cases:
            with self.subTest(path=path):
                self.write(path, content)
                finding = self.enrich('trivy', path, line, package='requests',
                                      installed_version='2.19.1', ecosystem=ecosystem)
                self.assertEqual(finding.context, [])
                self.assertEqual(finding.line, line)
                self.assertEqual(finding.package, 'requests')
                self.assertEqual(finding.installed_version, '2.19.1')
                self.assert_hidden(finding, 'private-neighbor-comment', 'private-inline-comment',
                                   'private-user', 'private-password', 'private-integrity-value',
                                   'private-description', 'private-wheel', 'private-hash')

    def test_python_secret_preview_masks_target_and_neighbor_values(self):
        self.write('credentials.py', 'neighbor = "private-neighbor-value"\n'
                   'api_key = "private-target-value"\n'
                   'consume(api_key)\n')
        finding = self.enrich('gitleaks', 'credentials.py', 2, commit=self.revision)
        self.assertTrue(finding.context)
        self.assertTrue(any(row['line'] == 2 and row['highlight'] for row in finding.context))
        self.assert_hidden(finding, 'private-neighbor-value', 'private-target-value')

    def test_multiline_pem_secret_is_fully_redacted(self):
        # Build the synthetic PEM at runtime so source scanners do not mistake
        # this redaction fixture for a credential committed to the repository.
        label = 'PRIVATE' + ' KEY'
        header = f'-----BEGIN {label}-----'
        footer = f'-----END {label}-----'
        self.write('private.pem', f'{header}\n'
                   'private-first-key-line\nprivate-second-key-line\n'
                   f'{footer}\n')
        finding = self.enrich('gitleaks', 'private.pem', 1, end_line=4, commit=self.revision)
        self.assertTrue(finding.context)
        self.assert_hidden(finding, 'BEGIN PRIVATE KEY', 'private-first-key-line',
                           'private-second-key-line', 'END PRIVATE KEY')
        self.assertTrue(all(row['code'] == '[REDACTED SECRET]' for row in finding.context))

    def test_secret_finding_does_not_hide_safely_masked_semgrep_context(self):
        self.write('app.py', 'api_key = "private-target-value"\neval(input_value)\n')
        findings = [Finding('semgrep', 'eval', 'error', 'app.py', 2, 'Review'),
                    Finding('gitleaks', 'secret', 'error', 'app.py', 1, 'Review', commit=self.revision)]
        enriched = attach_context(findings, self.snapshot, self.revision)
        self.assertTrue(all(finding.context for finding in enriched))
        for finding in enriched:
            self.assert_hidden(finding, 'private-target-value')

    def test_other_historical_commit_without_repository_has_reason_and_no_wrong_source(self):
        self.write('app.py', 'wrong_snapshot_value = input()\n')
        finding = self.enrich('gitleaks', 'app.py', 1, commit='b' * 40)
        self.assertEqual(finding.context, [])
        self.assertTrue(finding.context_note)
        self.assert_hidden(finding, 'wrong_snapshot_value')

    def test_ambiguous_dependency_line_is_not_fabricated(self):
        self.write('requirements.txt', 'requests==2.19.1\nrequests==2.19.1\n')
        finding = self.enrich('trivy', 'requirements.txt', 0, package='requests',
                              installed_version='2.19.1', ecosystem='pip')
        self.assertEqual(finding.line, 0)
        self.assertEqual(finding.context, [])
        self.assertEqual(finding.as_dict()['context'], [])

    def test_unavailable_sources_and_ambiguous_locations_have_explicit_reason(self):
        self.write('app.js', 'eval(input);\n')
        (self.snapshot / 'binary.js').write_bytes(b'const x = 1;\x00private-binary-value')
        (self.snapshot / 'invalid.js').write_bytes(b'\xffprivate-nonutf8-value')
        cases = [('missing.js', 1), ('binary.js', 1), ('invalid.js', 1),
                 ('../outside.js', 1), ('/outside.js', 1), ('C:\\outside.js', 1),
                 ('app.js', 0), ('app.js', 100)]
        for path, line in cases:
            with self.subTest(path=path, line=line):
                finding = self.enrich(path=path, line=line)
                self.assertEqual(finding.context, [])
                self.assertTrue(finding.context_note)

    def test_symlink_source_is_not_followed_even_within_snapshot(self):
        target = self.write('target.js', 'eval(input);\n')
        try:
            (self.snapshot / 'link.js').symlink_to(target)
        except OSError as exc:
            self.skipTest(f'Host does not permit symlink creation: {exc}')
        finding = self.enrich(path='link.js')
        self.assertEqual(finding.context, [])
        self.assertTrue(finding.context_note)

    def test_failed_secret_scan_suppresses_every_preview_with_explanation(self):
        self.write('app.js', 'eval(input);\n')
        self.write('requirements.txt', 'requests==2.19.1\n')
        findings = [Finding('semgrep', 'eval', 'error', 'app.js', 1, 'Review'),
                    Finding('trivy', 'CVE-fixture', 'high', 'requirements.txt', 1,
                            'Review', package='requests', installed_version='2.19.1'),
                    Finding('gitleaks', 'secret', 'error', 'app.js', 1, 'Review')]
        enriched = attach_context(findings, self.snapshot, self.revision, allow_context=False)
        self.assertTrue(all(finding.context == [] for finding in enriched))
        self.assertTrue(all(finding.context_note for finding in enriched if finding.scanner != 'trivy'))

    def test_dependency_source_is_hidden_in_text_and_json_even_for_legacy_findings(self):
        finding = Finding('trivy', 'CVE-fixture', 'high', 'requirements.txt', 42, 'Review',
                          package='requests', installed_version='2.19.1',
                          context=[{'line': 42, 'code': 'legacy-source-must-not-display', 'highlight': True}])
        for output_format in ('text', 'json'):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                _report([ScanResult(self.revision, [finding])], output_format, 'never')
            self.assertNotIn('legacy-source-must-not-display', output.getvalue())
            self.assertNotIn('Committed source', output.getvalue())
        self.assertEqual(finding.as_dict()['context'], [])

    def test_source_ansi_sequences_never_reach_text_or_json_preview(self):
        self.write('app.js', '// \x1b[31mprivate-comment\n'
                   'const value = "\x1b]0;private-title\x07";\neval(value);\n')
        finding = self.enrich(line=3)
        self.assertTrue(finding.context)
        self.assertNotIn('\x1b', '\n'.join(row['code'] for row in finding.context))
        self.assert_hidden(finding, 'private-comment', 'private-title')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            _report([ScanResult(self.revision, [finding])], 'text', 'never')
        self.assertNotIn('\x1b', output.getvalue())

    def test_historical_secret_uses_finding_commit_and_never_working_copy(self):
        repo = self.snapshot / 'repo'
        repo.mkdir()

        def git(*args):
            return subprocess.run(['git', '-C', str(repo), *args], check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()

        git('init', '-q')
        git('config', 'user.name', 'Context Test')
        git('config', 'user.email', 'context@example.invalid')
        source = repo / 'app.py'
        source.write_text('historical_key = "private-historical-value"\n'
                          'consume(historical_key)\n', encoding='utf-8')
        git('add', 'app.py')
        git('commit', '-qm', 'historical fixture')
        historical = git('rev-parse', 'HEAD')
        source.write_text('current_key = "private-current-value"\n', encoding='utf-8')
        git('add', 'app.py')
        git('commit', '-qm', 'current fixture')
        current = git('rev-parse', 'HEAD')
        source.write_text('working_key = "private-working-value"\n', encoding='utf-8')
        self.write('app.py', 'snapshot_key = "private-snapshot-value"\n')
        finding = Finding('gitleaks', 'secret', 'high', 'app.py', 1, 'Review', commit=historical)
        enriched = attach_context([finding], self.snapshot, current, repo=repo)[0]
        self.assertTrue(enriched.context)
        self.assertEqual(enriched.commit, historical)
        self.assertIn('historical_key', json.dumps(enriched.context))
        self.assert_hidden(enriched, 'private-historical-value', 'private-current-value',
                           'private-working-value', 'private-snapshot-value',
                           'current_key', 'working_key', 'snapshot_key')


if __name__ == '__main__':
    unittest.main()
