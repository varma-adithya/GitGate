# Git Security Gate

A small, dependency-free security policy checker for committed Git revisions. It can reject a local push through a `pre-push` hook and fail a GitHub Actions check. The scanner reads blobs from Git's committed tree, so uncommitted working files do not change its result.

## Get started

Requires Python 3.10+ and Git.

```sh
python -m pip install -e .
git-security-gate check --repo /path/to/your/repo
git-security-gate install-hook --repo /path/to/your/repo
```

The hook checks each local revision in a push. To protect a remote repository, copy `.github/workflows/security-gate.yml` into that repository and make its `security-gate` status check required in branch protection or rulesets. Local hooks can be bypassed, so the required remote check is the enforcement point.

`check` returns 0 on pass, 1 for findings or oversized files, and 2 for a Git or policy error. Use `--format json` to get machine-readable findings. The JSON `findings` array is also the interface for a future AI checker: each finding has `rule_id`, `severity`, `path`, `line`, and `message`.

## Built-in rules

| ID | Condition |
| --- | --- |
| SEC001 | PEM private key header |
| SEC002 | AWS, GitHub, or GitLab token format |
| SEC003 | Literal password, secret, API key, or access token assignment |
| SEC004 | Python `eval()` or `exec()` |
| SEC005 | Python `subprocess` call with `shell=True` |
| SEC006 | Python HTTP call with `verify=False` |
| SEC007 | Python `yaml.load()` without an explicit loader |

Python code rules use the AST, so they handle multiline calls. This is a starter policy, not a complete security audit or vulnerability database. The literal credential rule intentionally favors recall and may need project specific exclusions. Never print secret values in findings or logs.

## Configure conditions

Put `.security-gate.json` in the target repository:

```json
{
  "exclude": [".git/**", ".venv/**", "node_modules/**", "dist/**"],
  "rules": {"SEC004": false},
  "custom_rules": [
    {
      "id": "ORG001",
      "message": "Debug mode must not be enabled",
      "pattern": "DEBUG\\s*=\\s*True",
      "paths": ["*.py"]
    }
  ],
  "max_file_bytes": 1000000
}
```

Custom patterns are Python regular expressions applied to each line. All findings fail the gate. `exclude` replaces the default list. Oversized files fail the gate; binary and non-UTF-8 files are reported as skipped. For a stronger policy in a shared repository, protect policy and workflow changes with code owners and required review.

## Later AI checks

`scan_revision(..., extra_checkers=[...])` accepts a checker that takes `(path, content, policy)` and yields `Finding` objects. An AI adapter can use that interface without changing Git handling or report formats. Run it in CI after the fast rules, with a pinned model and explicit prompt version. Keep the model's output advisory until its false positive rate is measured; promote selected AI findings to blocking through policy. Send only code the repository owner permits to the model service.
