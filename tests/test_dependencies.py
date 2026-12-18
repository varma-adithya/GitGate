"""Dependency adapter tests use local reports and never contact a registry."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from git_security_gate import dependencies
from git_security_gate.core import GateError


class DependencyScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.snapshot = self.root / 'snapshot'
        self.snapshot.mkdir()
        self.policy = {'exclude': [], 'timeout_seconds': 5, 'max_file_bytes': 10000}

    def manifest(self, name='requirements.txt', content='requests==2.19.1\n'):
        path = self.snapshot / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')

    def report(self, **vulnerability_changes):
        vulnerability = {
            'VulnerabilityID': 'CVE-2024-12345', 'PkgName': 'requests',
            'InstalledVersion': '2.19.1', 'FixedVersion': '2.32.0',
            'Severity': 'HIGH', 'SeveritySource': 'nvd',
            'CVSS': {'nvd': {'V3Score': 7.5}},
            'PrimaryURL': 'https://example.invalid/CVE-2024-12345',
            'Title': 'private-scanner-title', 'Description': 'private-source',
        }
        vulnerability.update(vulnerability_changes)
        return {'SchemaVersion': 2, 'Results': [{
            'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip',
            'Packages': [{'Name': 'requests', 'Version': '2.19.1'}],
            'Vulnerabilities': [vulnerability],
        }]}

    def scan(self, data, code=0, raw=None):
        payload = raw if raw is not None else json.dumps(data).encode()

        def fake_run(command, cwd, timeout):
            # Accommodate either documented JSON transport: stdout or --output.
            for flag in ('--output', '-o'):
                if flag in command:
                    Path(command[command.index(flag) + 1]).write_bytes(payload)
            return subprocess.CompletedProcess(command, code, payload, b'private-stderr')

        with patch.object(dependencies, 'check_version'), patch.object(dependencies, 'run', side_effect=fake_run):
            return dependencies.scan_dependencies(self.snapshot, self.root, self.policy, 'trivy')

    def test_package_details_and_curated_output(self):
        self.manifest(content='# dependencies\nrequests==2.19.1\n')
        findings, coverage = self.scan(self.report())
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.scanner, 'trivy')
        self.assertEqual(finding.rule_id, 'CVE-2024-12345')
        self.assertEqual(finding.package, 'requests')
        self.assertEqual(finding.installed_version, '2.19.1')
        self.assertEqual(finding.fixed_version, '2.32.0')
        self.assertEqual(finding.ecosystem, 'pip')
        self.assertEqual(finding.severity, 'high')
        self.assertEqual(finding.cvss_score, 7.5)
        self.assertEqual(finding.reference, 'https://example.invalid/CVE-2024-12345')
        self.assertEqual((finding.path, finding.line), ('requirements.txt', 2))
        self.assertEqual(coverage['status'], 'partial')
        self.assertEqual(coverage['packages_scanned'], 1)
        self.assertEqual(coverage['severity_counts']['high'], 1)
        self.assertTrue(coverage['manifests'])
        self.assertNotIn('private-', repr(findings))
        self.assertNotIn('private-', repr(coverage))

    def test_empty_fixed_version_and_absent_cvss(self):
        self.manifest()
        findings, _ = self.scan(self.report(FixedVersion='', CVSS={}))
        self.assertEqual(findings[0].fixed_version, '')
        self.assertIsNone(findings[0].cvss_score)

    def test_all_normalized_severities(self):
        self.manifest()
        for severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'):
            with self.subTest(severity=severity):
                findings, coverage = self.scan(self.report(Severity=severity))
                self.assertEqual(findings[0].severity, severity.lower())
                self.assertEqual(coverage['severity_counts'][severity.lower()], 1)

    def test_ghsa_identifier(self):
        self.manifest()
        findings, _ = self.scan(self.report(VulnerabilityID='GHSA-abcd-1234-efgh'))
        self.assertEqual(findings[0].rule_id, 'GHSA-abcd-1234-efgh')

    def test_clean_report_counts_analyzed_packages(self):
        self.manifest()
        data = self.report()
        data['Results'][0]['Vulnerabilities'] = []
        findings, coverage = self.scan(data)
        self.assertEqual(findings, [])
        self.assertEqual(coverage['status'], 'partial')
        self.assertEqual(coverage['packages_scanned'], 1)
        self.assertEqual(sum(coverage['severity_counts'].values()), 0)

    def test_resolved_lockfile_with_analyzed_inventory_is_complete(self):
        self.manifest('poetry.lock', '[[package]]\nname = "requests"\nversion = "2.19.1"\n')
        data = self.report()
        data['Results'][0]['Target'] = 'poetry.lock'
        data['Results'][0]['Type'] = 'poetry'
        findings, coverage = self.scan(data)
        self.assertEqual(coverage['status'], 'complete')
        self.assertEqual(coverage['packages_scanned'], 1)
        self.assertEqual(findings[0].path, 'poetry.lock')
        self.assertEqual(findings[0].line, 3 if sys.version_info >= (3, 11) else 0)
        self.assertEqual(findings[0].end_line, findings[0].line)

    def test_npm_lock_uses_matching_package_version_line(self):
        self.manifest('package-lock.json', '{\n"lockfileVersion": 3,\n"packages": {\n'
                      '"node_modules/adjacent": {"version": "2.19.1"},\n'
                      '"node_modules/requests": {\n"version": "2.19.1"\n}\n}\n}\n')
        data = self.report()
        data['Results'][0].update(Target='package-lock.json', Type='npm')
        findings, _ = self.scan(data)
        self.assertEqual((findings[0].line, findings[0].end_line), (6, 6))

    def test_lockfile_without_any_inventory_is_partial(self):
        self.manifest('poetry.lock', '[[package]]\nname = "requests"\nversion = "2.19.1"\n')
        data = self.report()
        data['Results'][0].update(Target='poetry.lock', Type='poetry', Packages=[], Vulnerabilities=[])
        _, coverage = self.scan(data)
        self.assertEqual(coverage['status'], 'partial')
        self.assertEqual(coverage['packages_scanned'], 0)

    def test_no_manifests_is_not_applicable(self):
        findings, coverage = self.scan({'SchemaVersion': 2, 'Results': []})
        self.assertEqual(findings, [])
        self.assertEqual(coverage['status'], 'not-applicable')
        self.assertEqual(coverage['packages_scanned'], 0)

    def test_unanalyzed_manifest_is_partial(self):
        self.manifest()
        findings, coverage = self.scan({'SchemaVersion': 2, 'Results': []})
        self.assertEqual(findings, [])
        self.assertEqual(coverage['status'], 'partial')
        self.assertEqual(coverage['packages_scanned'], 0)

    def test_empty_package_inventory_is_not_claimed_as_complete(self):
        self.manifest()
        data = self.report()
        data['Results'][0]['Packages'] = []
        data['Results'][0]['Vulnerabilities'] = []
        _, coverage = self.scan(data)
        self.assertEqual(coverage['status'], 'partial')
        self.assertEqual(coverage['packages_scanned'], 0)

    def test_unlocked_package_json_is_partial(self):
        self.manifest('package.json', '{"dependencies":{"lodash":"^4.17.0"}}')
        _, coverage = self.scan({'SchemaVersion': 2, 'Results': []})
        self.assertEqual(coverage['status'], 'partial')

    @unittest.skipIf(sys.version_info < (3, 11), 'TOML scope inspection requires tomllib')
    def test_build_only_project_explains_scope_without_claiming_runtime_gap(self):
        self.manifest('pyproject.toml', '[build-system]\nrequires = ["setuptools>=68"]\n'
                      '[project]\nname = "example"\n')
        _, coverage = self.scan({'SchemaVersion': 2, 'Results': []})
        self.assertEqual(coverage['status'], 'partial')
        self.assertEqual(coverage['packages_scanned'], 0)
        self.assertIn('no runtime or optional dependencies declared', ' '.join(coverage['notes']))
        self.assertIn('build-system requirements', ' '.join(coverage['warnings']))
        self.assertNotIn('add a supported resolved lockfile', ' '.join(coverage['warnings']))

    @unittest.skipIf(sys.version_info < (3, 11), 'TOML scope inspection requires tomllib')
    def test_project_without_declared_packages_is_not_applicable(self):
        self.manifest('pyproject.toml', '[project]\nname = "example"\ndependencies = []\n')
        with patch.object(dependencies, 'check_version') as version:
            _, coverage = dependencies.scan_dependencies(self.snapshot, self.root, self.policy, 'trivy')
        version.assert_not_called()
        self.assertEqual(coverage['status'], 'not-applicable')

    def test_pyproject_dependency_gaps_are_retained(self):
        declarations = ('dependencies = ["requests>=2"]', 'dynamic = ["dependencies"]',
                        '[project.optional-dependencies]\ntest = ["pytest"]',
                        '[dependency-groups]\ndev = ["pytest"]')
        for declaration in declarations:
            with self.subTest(declaration=declaration):
                self.manifest('pyproject.toml', '[project]\nname = "example"\n' + declaration + '\n')
                _, coverage = self.scan({'SchemaVersion': 2, 'Results': []})
                self.assertEqual(coverage['status'], 'partial')
                self.assertTrue(coverage['warnings'])

    def test_malformed_pyproject_retains_coverage_gap(self):
        self.manifest('pyproject.toml', '[project\n')
        _, coverage = self.scan({'SchemaVersion': 2, 'Results': []})
        self.assertEqual(coverage['status'], 'partial')

    def test_ranged_requirements_do_not_claim_complete_coverage(self):
        self.manifest(content='requests>=2.19.1\n')
        _, coverage = self.scan(self.report())
        self.assertEqual(coverage['status'], 'partial')

    def test_location_requires_a_unique_exact_pin(self):
        for content in ('requests>=2.19.1\n', 'requests==2.19.1\nrequests==2.19.1\n', 'requests==2.20.0\n'):
            with self.subTest(content=content):
                self.manifest(content=content)
                findings, _ = self.scan(self.report())
                self.assertEqual(findings[0].line, 0)

    def test_invalid_json_and_failed_execution_are_sanitized(self):
        self.manifest()
        for raw, code in ((b'private-invalid-json', 0), (b'private-stderr', 2)):
            with self.subTest(code=code), self.assertRaises(GateError) as caught:
                self.scan(None, code=code, raw=raw)
            self.assertNotIn('private-', str(caught.exception))

    def test_malformed_reports_fail_closed(self):
        self.manifest()
        reports = [[], {}, {'SchemaVersion': 2, 'Results': {}},
                   {'SchemaVersion': 2, 'Results': [None]}]
        for key, value in (('Packages', {}), ('Vulnerabilities', {}), ('Target', '../outside.txt')):
            data = self.report()
            data['Results'][0][key] = value
            reports.append(data)
        for data in reports:
            with self.subTest(data=data), self.assertRaises(GateError):
                self.scan(data)

    def test_malformed_vulnerability_is_rejected(self):
        self.manifest()
        for changes in ({'VulnerabilityID': 'bad\nidentifier'}, {'PkgName': 'requests\x1b[31m'},
                        {'InstalledVersion': None}, {'CVSS': {'nvd': {'V3Score': 99}}}):
            with self.subTest(changes=changes), self.assertRaises(GateError):
                self.scan(self.report(**changes))

    def test_reported_target_must_be_inside_snapshot(self):
        self.manifest()
        data = copy.deepcopy(self.report())
        data['Results'][0]['Target'] = str(self.root / 'outside.txt')
        with self.assertRaises(GateError):
            self.scan(data)


if __name__ == '__main__':
    unittest.main()
