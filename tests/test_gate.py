import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from git_security_gate.cli import main
from git_security_gate.core import Finding, GateError, load_policy, scan_revision, scan_text


def run_git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        run_git(self.repo, "init", "-q")
        run_git(self.repo, "config", "user.email", "test@example.invalid")
        run_git(self.repo, "config", "user.name", "Test")

    def commit(self, name, content):
        (self.repo / name).write_text(content, encoding="utf-8")
        run_git(self.repo, "add", name)
        run_git(self.repo, "commit", "-qm", "test")
        return run_git(self.repo, "rev-parse", "HEAD")

    def test_scans_committed_tree_and_not_working_copy(self):
        sha = self.commit("app.py", "password" + " = 'real-credential-123'\n")
        (self.repo / "app.py").write_text("print('clean')\n", encoding="utf-8")
        findings, skipped = scan_revision(self.repo, sha, load_policy(self.repo))
        self.assertEqual([f.rule_id for f in findings], ["SEC003"])
        self.assertEqual(skipped, [])
        self.assertNotIn("real-credential-123", repr(findings))

    def test_python_ast_rules_handle_multiline_calls(self):
        content = "import subprocess\nsubprocess.run(\n    ['ls'],\n    shell=True,\n)\nrequests.get('https://example.test', verify=False)\nyaml.load(data)\neval(value)\n"
        findings = scan_text("app.py", content, load_policy(self.repo))
        self.assertEqual({f.rule_id for f in findings}, {"SEC004", "SEC005", "SEC006", "SEC007"})

    def test_custom_rule_and_disable_builtin(self):
        config = {"rules": {"SEC004": False}, "custom_rules": [{"id": "ORG001", "message": "Debug mode", "pattern": "DEBUG\\s*=\\s*True", "paths": ["*.py"]}]}
        (self.repo / ".security-gate.json").write_text(json.dumps(config), encoding="utf-8")
        policy = load_policy(self.repo)
        findings = scan_text("app.py", "DEBUG = True\neval(user_input)\n", policy)
        self.assertEqual([f.rule_id for f in findings], ["ORG001"])
        self.assertEqual(scan_text("config.txt", "DEBUG = True\n", policy), [])

    def test_invalid_regex_fails_closed(self):
        (self.repo / ".security-gate.json").write_text(json.dumps({"custom_rules": [{"id": "ORG001", "message": "bad", "pattern": "["}]}), encoding="utf-8")
        with self.assertRaises(GateError):
            load_policy(self.repo)

    def test_cli_check_exit_and_json(self):
        sha = self.commit("app.py", "secret" + " = 'production-token-123'\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["check", "--repo", str(self.repo), "--revision", sha, "--format", "json"])
        self.assertEqual(result, 1)
        data = json.loads(output.getvalue())
        self.assertEqual(data["findings"][0]["rule_id"], "SEC003")
        self.assertNotIn("production-token-123", output.getvalue())

    def test_pre_push_checks_all_refs(self):
        bad_sha = self.commit("bad.py", "eval(input())\n")
        good_sha = self.commit("good.py", "print('ok')\n")
        # Both refs are scanned even if the first one fails.
        lines = f"refs/heads/bad {bad_sha} refs/heads/bad {'0'*40}\nrefs/heads/good {good_sha} refs/heads/good {'0'*40}\n"
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO(lines)), contextlib.redirect_stdout(output):
            result = main(["pre-push", "--repo", str(self.repo)])
        self.assertEqual(result, 1)
        self.assertIn("SEC004", output.getvalue())

    def test_oversized_file_fails(self):
        self.commit("big.txt", "x" * 10)
        (self.repo / ".security-gate.json").write_text('{"max_file_bytes": 5}', encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["check", "--repo", str(self.repo)]), 1)

    def test_extension_checker_receives_committed_content(self):
        sha = self.commit("app.txt", "review this\n")

        def checker(path, content, policy):
            if "review this" in content:
                yield Finding("AI001", "warning", path, 1, "Needs review")

        findings, _ = scan_revision(self.repo, sha, load_policy(self.repo), [checker])
        self.assertEqual([(f.rule_id, f.path) for f in findings], [("AI001", "app.txt")])


if __name__ == "__main__":
    unittest.main()
