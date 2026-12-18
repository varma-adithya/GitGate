"""Dependency presentation and orchestration regression tests, without scanners."""
import contextlib
import io
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from git_security_gate.cli import _report
from git_security_gate.core import Finding, GateError, ScanResult, scan_revision


class DependencyReportingTests(unittest.TestCase):
    def test_zero_scanned_versions_never_claims_no_known_vulnerabilities(self):
        for status in ('partial', 'complete', 'not-applicable'):
            with self.subTest(status=status):
                coverage = {'status': status, 'packages_scanned': 0, 'severity_counts': {},
                            'notes': ['pyproject.toml: no runtime or optional dependencies declared']}
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    _report([ScanResult('a' * 40, dependencies=coverage)], 'text', 'never')
                text = output.getvalue()
                self.assertNotIn('No known vulnerabilities found', text)
                self.assertIn('no runtime or optional dependencies declared', text)
                if status != 'not-applicable':
                    self.assertIn('No package versions were assessed', text)

    def test_severity_colors_and_package_metadata_without_invented_line(self):
        styles = {'critical': '1;97;41', 'high': '1;31', 'medium': '1;33',
                  'low': '1;36', 'unknown': '1;33'}
        for severity, style in styles.items():
            with self.subTest(severity=severity):
                finding = Finding('trivy', 'CVE-2024-12345', severity, 'poetry.lock', 0,
                                  'Known package vulnerability', title='Vulnerable dependency',
                                  recommendation='Upgrade to 2.32.0 and regenerate the lockfile',
                                  package='requests', installed_version='2.19.1', fixed_version='2.32.0',
                                  ecosystem='poetry', cvss_score=7.5, cvss_source='nvd',
                                  reference='https://example.invalid/advisory')
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(_report([ScanResult('a' * 40, [finding])], 'text', 'always'), 1)
                text = output.getvalue()
                self.assertIn(f'\x1b[{style}m  Severity: {severity.upper()}', text)
                plain = re.sub(r'\x1b\[[0-9;]*m', '', text)
                self.assertIn('poetry.lock (line unavailable)', plain)
                self.assertNotIn('poetry.lock:0', plain)
                for expected in ('requests 2.19.1 (poetry)', 'CVSS: 7.5 (nvd)', '2.32.0',
                                 'https://example.invalid/advisory'):
                    self.assertIn(expected, plain)

    def test_dependency_scanner_failure_keeps_other_scanner_findings_and_returns_error(self):
        finding = Finding('semgrep', 'unsafe-eval', 'error', 'app.py', 1, 'Review eval')
        with patch('git_security_gate.core.resolve_revision', return_value='a' * 40), \
             patch('git_security_gate.core.git', return_value=b'false'), \
             patch('git_security_gate.core.materialize'), \
             patch('git_security_gate.scanners.scan_gitleaks', return_value=([], [])) as secrets, \
             patch('git_security_gate.scanners.scan_semgrep', return_value=([finding], [])) as code, \
             patch('git_security_gate.dependencies.scan_dependencies', side_effect=GateError('database unavailable')) as deps:
            result = scan_revision(Path.cwd(), 'HEAD', trivy='custom-trivy')
        self.assertEqual(result.exit_code, 2)
        self.assertEqual([f.rule_id for f in result.findings], ['unsafe-eval'])
        self.assertTrue(any('trivy' in e and 'database unavailable' in e for e in result.errors))
        self.assertEqual(result.dependencies['status'], 'error')
        secrets.assert_called_once()
        code.assert_called_once()
        deps.assert_called_once()
        self.assertEqual(deps.call_args.args[-1], 'custom-trivy')

    def test_no_findings_with_partial_coverage_reports_limits_and_passes(self):
        coverage = {'status': 'partial', 'packages_scanned': 1, 'severity_counts': {},
                    'warnings': ['requirements.txt: indirect dependencies are not fully resolved']}
        result = ScanResult('a' * 40, dependencies=coverage)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(_report([result], 'text', 'never'), 0)
        text = output.getvalue()
        self.assertIn('Dependency coverage: partial', text)
        self.assertIn('1 package versions checked', text)
        self.assertIn('No known vulnerabilities found in the package versions checked.', text)
        self.assertIn('Coverage note: requirements.txt: indirect dependencies are not fully resolved', text)
        self.assertIn('Security gate pass:', text)


if __name__ == '__main__':
    unittest.main()
