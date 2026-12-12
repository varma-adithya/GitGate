"""Locations identify parsed declarations and fail closed on ambiguity."""
import json
from pathlib import Path
import tempfile
import unittest

from git_security_gate.declarations import MAX_BYTES, dependency_location


class DeclarationLocationsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.snapshot = Path(self.temp.name)

    def locate(self, text, target='package-lock.json', name='wanted', version='1.2.3'):
        (self.snapshot / target).write_text(text, encoding='utf-8')
        return dependency_location(self.snapshot, target, name, version, 'npm')

    def test_requirements_exact_pin_and_normalized_name(self):
        self.assertEqual(self.locate('# comment\nWanted_pkg[extra] == 1.2.3 # reason\n',
                                     'requirements-prod.txt', 'wanted-pkg'), (2, 2))

    def test_requirements_missing_ranged_wrong_version_and_duplicate(self):
        for text in ('wanted>=1.2.3\n', 'wanted==1.2.*\n', 'wanted==9\n',
                     'wanted==1.2.3\nwanted==1.2.3\n'):
            with self.subTest(text=text):
                self.assertEqual(self.locate(text, 'requirements.txt'), (0, 0))

    def test_npm_v2_v3_field_is_scoped_to_matching_package(self):
        for lock_version in (2, 3):
            text = json.dumps({'lockfileVersion': lock_version, 'packages': {
                'node_modules/adjacent': {'version': '1.2.3'},
                'node_modules/wanted': {'description': '1.2.3', 'version': '1.2.3'},
                'node_modules/next': {'version': '1.2.3'}}}, indent=2)
            expected = next(i for i, line in enumerate(text.splitlines(), 1)
                            if '"description"' in line) + 1
            self.assertEqual(self.locate(text), (expected, expected))

    def test_npm_nested_scoped_name(self):
        text = '{"lockfileVersion":3,"packages":{"node_modules/outer/node_modules/@scope/wanted":{\n"version":"1.2.3"}}}'
        self.assertEqual(self.locate(text, name='@scope/wanted'), (2, 2))

    def test_npm_v1_recurses_dependencies_without_matching_adjacent_version(self):
        text = json.dumps({'lockfileVersion': 1, 'dependencies': {
            'outer': {'version': '1.2.3', 'dependencies': {
                'wanted': {'version': '1.2.3'}}}}}, indent=2)
        expected = next(i for i, line in enumerate(text.splitlines(), 1)
                        if '"wanted"' in line) + 1
        self.assertEqual(self.locate(text), (expected, expected))

    def test_npm_duplicates_unknown_wrong_version_and_key_suffix(self):
        cases = [
            '{"lockfileVersion":3,"packages":{"node_modules/wanted":{"version":"1.2.3"},"node_modules/a/node_modules/wanted":{"version":"1.2.3"}}}',
            '{"lockfileVersion":3,"packages":{"node_modules/wanted":{"version":"1.2.3","version":"1.2.3"}}}',
            '{"lockfileVersion":3,"packages":{"node_modules/wanted":{"version":"1.2.3"},"node_modules/wanted":{"version":"1.2.3"}}}',
            '{"lockfileVersion":3,"packages":{"node_modules/wanted":{"version":"9"}}}',
            '{"lockfileVersion":3,"packages":{"node_modules/notwanted":{"version":"1.2.3"}}}',
            '{"lockfileVersion":99,"packages":{"node_modules/wanted":{"version":"1.2.3"}}}',
            '{"lockfileVersion":true,"dependencies":{"wanted":{"version":"1.2.3"}}}',
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertEqual(self.locate(text), (0, 0))

    def test_npm_escaped_keys_and_values(self):
        text = '{"lockfileVersion":3,"packages":{"node_modules/wan\\u0074ed":{"version":"1.2.\\u0033"}}}'
        self.assertEqual(self.locate(text), (1, 1))

    def test_poetry_uv_name_and_version_must_share_package(self):
        try:
            import tomllib
        except ImportError:
            self.skipTest('TOML locations require Python 3.11 or later')
        for target in ('poetry.lock', 'uv.lock'):
            text = '[[package]]\nname = "other"\nversion = "1.2.3"\n\n[[package]]\nname = "wanted"\nversion = "1.2.3"\n'
            self.assertEqual(self.locate(text, target), (7, 7))
            self.assertEqual(self.locate(text + '\n[[package]]\nname="wanted"\nversion="1.2.3"\n', target), (0, 0))
            self.assertEqual(self.locate(text.replace('name = "wanted"', 'name = "different"'), target), (0, 0))

    def test_no_location_for_missing_unsupported_malformed_or_oversized_file(self):
        self.assertEqual(dependency_location(self.snapshot, 'missing', 'wanted', '1.2.3', 'npm'), (0, 0))
        self.assertEqual(self.locate('wanted==1.2.3', 'unsupported.lock'), (0, 0))
        for text in ('', '{', '{"a": [1,]}', '{} trailing', '[' * 70 + '0' + ']' * 70,
                     ' ' * (MAX_BYTES + 1)):
            with self.subTest(length=len(text)):
                self.assertEqual(self.locate(text), (0, 0))

    def test_outside_snapshot_is_not_read(self):
        self.assertEqual(dependency_location(self.snapshot, '../requirements.txt', 'wanted', '1.2.3', 'pip'), (0, 0))
