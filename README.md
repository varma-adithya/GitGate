# Git Security Gate

A Python coordinator for **Gitleaks**, **Semgrep**, and **Trivy**. Gitleaks checks the full Git history reachable from the selected commit; Semgrep checks that commit's exported file snapshot; Trivy checks supported dependency manifests and lockfiles in that snapshot for known vulnerabilities. Uncommitted edits do not change the default policy or scanned code. These scanners replace the prototype's handwritten security rules.

The three scanners run concurrently through a thread pool capped at three workers per revision. They share a read-only committed snapshot and have separate temporary report/configuration directories. All results are collected before reporting or cleanup; any scanner error still blocks the gate, and successful findings from the other scanners are preserved. Report ordering remains deterministic. Additional extension checkers and multiple pushed revisions remain sequential to bound resource use. Scan time is generally governed by the slowest scanner plus snapshot/report overhead; CPU contention, rule downloads, and database updates can affect actual performance.

Interactive text scans display a live progress bar on stderr with elapsed time and each scanner's waiting/running/done/error status. Five equal steps are counted: preparation, Gitleaks, Semgrep, Trivy, and reporting. Percentages reflect completed steps, not elapsed work or estimated time remaining. A completed scanner can still have security findings; 100% means scanning finished, while the final report decides pass/fail. Updates follow actual scanner completion, even while another scanner is still running. The bar uses ASCII and adapts to terminal width. Narrow terminals abbreviate scanner names as G, S, and T.

Both `check` and `pre-push` accept `--progress auto|always|never`. The default `auto` shows animation when stderr is a terminal and `TERM` is not `dumb`. `always` forces the bar for text output, and `never` disables it. JSON disables all progress output even with `--progress always`; redirected stderr stays clean in auto mode. The progress line ends before findings print. Existing hooks automatically use this display without reinstalling.

## Install

Requires Git, Python 3.10+, and the pinned scanner versions. Run from this project's checkout. The installers download the pinned Gitleaks and Trivy release archives and verify their published checksums.

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e . semgrep==1.188.0
.\.venv\Scripts\python.exe scripts/install_gitleaks.py --destination .tools/bin
.\.venv\Scripts\python.exe scripts/install_trivy.py --destination .tools/trivy
.\.venv\Scripts\git-security-gate.exe check --repo C:/path/to/repository --gitleaks "$PWD/.tools/bin/gitleaks.exe" --semgrep "$PWD/.venv/Scripts/semgrep.exe" --trivy "$PWD/.tools/trivy/trivy.exe"
.\.venv\Scripts\git-security-gate.exe install-hook --repo C:/path/to/repository --gitleaks "$PWD/.tools/bin/gitleaks.exe" --semgrep "$PWD/.venv/Scripts/semgrep.exe" --trivy "$PWD/.tools/trivy/trivy.exe"
```

Linux/macOS:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e . semgrep==1.188.0
.venv/bin/python scripts/install_gitleaks.py --destination .tools/bin
.venv/bin/python scripts/install_trivy.py --destination .tools/trivy
.venv/bin/git-security-gate check --repo /path/to/repository --gitleaks "$PWD/.tools/bin/gitleaks" --semgrep "$PWD/.venv/bin/semgrep" --trivy "$PWD/.tools/trivy/trivy"
.venv/bin/git-security-gate install-hook --repo /path/to/repository --gitleaks "$PWD/.tools/bin/gitleaks" --semgrep "$PWD/.venv/bin/semgrep" --trivy "$PWD/.tools/trivy/trivy"
```

The installed hook binds the interpreter and scanner paths for GUI Git clients and refuses to replace an existing hook. For an existing hook, invoke `git-security-gate pre-push` with the appropriate scanner paths, preserving Git's standard input. `check` and `pre-push` accept `--config`, `--gitleaks`, `--semgrep`, `--trivy`, and `--format json`; `check` also accepts `--revision` (default `HEAD`).

Use a full clone. Shallow repositories fail with an error; fetch complete history before scanning. Removing a secret in a later commit does not remove it from reachable history. Submodules require separate gate runs and currently cause an error rather than a claim of complete coverage.

## Policy and reports

Commit `.security-gate.json` in the target repository. Policy changes take effect after committing them; use `--config /absolute/path/policy.json` to explicitly select an external JSON policy. Without a committed policy, the defaults are:

```json
{
  "exclude": [".git/**", ".venv/**", "venv/**", "node_modules/**", "dist/**", "build/**", "coverage/**", "*.min.js", "*.map"],
  "semgrep_configs": ["p/ci"],
  "max_file_bytes": 1000000,
  "timeout_seconds": 300
}
```

These are the supported keys. Old `rules` and `custom_rules` keys are rejected; migrate code checks to Semgrep rules. `exclude` replaces the default list and controls Semgrep targets and the snapshot size check. It does not suppress Gitleaks history findings. Use a committed `.gitleaks.toml` or `.gitleaksignore` for Gitleaks configuration. Without a custom Gitleaks configuration, its built-in defaults apply.

The default policy, Gitleaks configuration, ignore file, and local Semgrep rules come from the selected commit. Relative local `semgrep_configs` paths resolve against its snapshot, including when using an external JSON policy. Commit local rule files with the scanned code. Registry configurations such as `p/ci` require network access and may change independently of the pinned Semgrep executable; vendor reviewed rules into the repository for reproducible scans. See [the example policy](examples/.security-gate.json) and [its minimal eval rule](examples/semgrep.yml). Copy both files to a target repository's root and commit them to use that example.

This project's own `.security-gate.json` uses the checked-in `rules/semgrep-ci.json` bundle rather than fetching `p/ci` during each push. Its source and update details are recorded in [rules/README.md](rules/README.md). The policy excludes that exact JSON file as a Semgrep scan target because its detection patterns are data and otherwise match their own rules; the file is still loaded as rules and scanned by Gitleaks. Semgrep's project root is fixed to the exported snapshot, so relative exclusions also work when temporary files are inside another Git checkout. This removes the registry download from this repository's Semgrep scans; other repositories that select registry rules still need network access. Timeouts fail the scan and explain whether to check remote rule access or local rule performance. Commit policy and rule changes together before expecting the pre-push hook to use them.

The `.gitleaksignore` file excludes one exact historical finding: nonfunctional PEM-shaped text in a source-preview redaction test. The exception specifies its commit, file, rule, and line rather than excluding the test directory. The test constructs its placeholder PEM at runtime now, and still verifies that multiline secrets are completely redacted.

All findings block the gate. Exit codes are **0** for pass, **1** for findings, and **2** for errors, including missing or incompatible scanners, scanner failures/timeouts, invalid policy, or oversized snapshot files. Gitleaks and Semgrep must finish successfully, and Trivy must finish successfully whenever dependency scanning is applicable, for a pass. Reports give a file/line/column location, issue title, explanation, suggested fix, and committed revision. Known issue families have curated explanations; other rules receive general review guidance. Scanner messages containing code or secret values are not echoed.

Findings include numbered committed context where a source location can be resolved safely, with `>` marking the matched lines. Semgrep previews use conservative masking for source text, including languages beyond Python: quoted literals, comments, and potentially sensitive tokens are masked. Gitleaks previews come from the historical commit attached to the finding and redact the secret before displaying surrounding context. Dependency findings show package/version/advisory details and the manifest location, without any code excerpts in text or JSON. Scanner-supplied source snippets and secret values are never echoed verbatim.

Dependency location lookup supports unique exact requirements pins, npm `package-lock.json` v1–v3 version fields, and `poetry.lock`/`uv.lock` version fields; these positions are retained without displaying dependency source. Poetry and uv declaration locations require Python 3.11+ for TOML parsing; on Python 3.10 the locations remain unavailable. Other formats can still have dependency findings without a precise line. Preview availability is separate from scanner coverage. Unknown or ambiguous locations, unsupported declaration formats, missing files, binary or invalid UTF-8 content, unparseable Python, and preview limits can leave a finding without an excerpt; `context_note` explains redaction or why context is unavailable and appears as `Preview:` in text reports. All previews are suppressed if Gitleaks fails, because redaction coverage could not be established. Historical secret line numbers refer to their original commit, while Semgrep and dependency line numbers refer to the selected committed snapshot. Either can differ from the current working copy; uncommitted edits do not change displayed source.

Terminal reports use cyan locations, red issue titles, yellow explanations, green suggested fixes, gray context, and white-on-red matched lines. Passing summaries are green; failures and errors are red. Color defaults to `--color auto`, which detects terminal support and enables Windows virtual terminal processing when available. `--color always` forces ANSI color; `--color never` disables it. Both `check` and `pre-push` accept the option. Labels and `>` markers remain readable without color. Redirected output stays plain in auto mode, and JSON never contains color escapes, even with `--color always`. In auto mode, `NO_COLOR` disables color; `FORCE_COLOR=1` forces it unless `NO_COLOR` is present or `TERM=dumb`. An explicit color option takes priority over these environment settings.

JSON output keeps `schema_version: 1`, `exit_code`, and `scans`; each scan includes `revision`, `status`, `findings`, `skipped`, `errors`, and `dependencies`. Findings retain `scanner`, `rule_id`, `severity`, `path`, `line`, `message`, and `commit`, with additive `title`, `recommendation`, `end_line`, `column`, `end_column`, `context`, and `context_note` fields. Context rows have the actual file `line`, masked `code`, and `highlight`; numbering is never relative to the excerpt or finding list. Dependency `context` is always empty. Dependency findings additionally include `package`, `installed_version`, `fixed_version`, `ecosystem`, `cvss_score`, `cvss_source`, and `reference`. Missing source locations have `line: 0` in JSON and are labeled "line unavailable" in text; dependency declaration locations are used only when they can be resolved without ambiguity; an exact requirements name/version match must be unique. Hooks using an editable installation pick up report changes automatically. Reinstall an existing hook to persist a newly configured Trivy executable path; hook installation refuses to overwrite a hook, so preserve any custom hook logic when updating it.

Example terminal output:

```text
app.py:72:14: Unsafe shell execution [semgrep/...subprocess-injection]
  Commit: 9308ae037529 (line numbers refer to this committed version)
  Why: A shell command may interpret untrusted input as executable commands.
  Fix: Pass an argument list with shell=False; validate input and avoid constructing shell command strings.
  Committed source (file line numbers; sensitive values redacted):
  >   72 |     result = subprocess.run(**************** + host, shell=True, ...)
```

Dependency findings retain their manifest line location and version details without displaying source:

```text
requirements.txt:13: Vulnerable dependency [CVE-…]
  Package: requests 2.32.3 (pip)
  Severity: MEDIUM
```

A historical secret preview masks the credential and identifies the commit that contained it:

```text
config.py:3: Potential exposed credential [gitleaks/…]
  Commit: 9308ae037529 (line numbers refer to this committed version)
  Committed source (file line numbers; sensitive values redacted):
  >    3 | DEMO_GITHUB_TOKEN = "[REDACTED SECRET]"
```

These abbreviated examples illustrate the locations and context; the actual masking and context note depend on the finding.

Coverage depends on the selected rules and their supported languages. Semgrep may skip binary, unsupported, or ignored files; the snapshot does not follow Git symlinks. A passing scan means no findings from these checks, not proof that the repository has no vulnerabilities.

## Dependency vulnerability coverage

Trivy runs `fs --scanners vuln` against the selected commit's snapshot with full package reporting enabled. It does not install dependencies, run package scripts, or execute repository code. Its vulnerability database may need network access to download or update; the scanner version is pinned, while advisory data changes over time.

Dependency findings report the package, installed version, advisory identifier (a CVE when available), severity (`critical`, `high`, `medium`, `low`, or `unknown`), CVSS score when available, and fixed versions when an advisory provides them. All dependency vulnerability findings block the gate, including low and unknown severity. A fixed version is advisory information; review compatibility and regenerate the committed lockfile before upgrading.

Coverage is limited to supported committed manifests and lockfiles that provide resolved package versions. Direct and transitive dependencies are included only when represented in those files. Recognized declarations without a supported lockfile, unresolved version ranges, or files that produce no matching packages receive coverage warnings; arbitrary unsupported file formats cannot be automatically identified. Flat requirements files are conservatively marked partial, even if generated by `pip freeze`, because completeness of their dependency graph cannot be established; their listed versions are still checked. When no recognized dependency files are present, dependency scanning is marked not applicable. The gate does not invent a security rating or assess package maintenance, malware, or typosquatting. A dependency pass means no known vulnerabilities were found in the packages actually identified by this scan.

Each scan's `dependencies` object reports `status` (`complete`, `partial`, `not-applicable`, or `error`), `manifests`, `packages_scanned`, `severity_counts`, `packages`, and `warnings`. Inventory rows contain the package name, version, ecosystem, manifest path, vulnerability count, and highest reported severity (`none_reported` when no vulnerability was found). Partial coverage is visible but does not itself block; known vulnerabilities of every severity and applicable scanner failures block. The initial manifest discovery supports Python requirements/Pipfile/Poetry/uv/pylock files, npm/yarn/pnpm locks, Go, Cargo, Bundler, Composer, .NET package locks, and Maven/Gradle locks. Parser support is checked through actual returned package inventory; zero inventory is never labeled complete.

If zero package versions were assessed, the text report says so instead of claiming that no vulnerabilities were found. On Python 3.11+, static `pyproject.toml` declarations can distinguish a project with no runtime dependencies from a missing dependency lockfile. This product declares only a build requirement (`setuptools>=68`), so its report explains that the build dependency versions remain unassessed and retains partial coverage. This does not audit the separately installed scanners or their environments. Dependency scope explanations are also included in the JSON `notes` list; Python 3.10 retains conservative coverage warnings when TOML inspection is unavailable.

## Required merge gate

The [workflow](.github/workflows/security-gate.yml) demonstrates the [composite action](action.yml) in this repository. The action runs on Linux and installs the product and pinned scanners automatically. For another repository, publish this project to a GitHub repository first, then use a reviewed full commit SHA:

```yaml
name: Security gate
on: [push, pull_request]
jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - uses: YOUR_ORG/git-security-gate@REVIEWED_COMMIT_SHA
        with:
          revision: HEAD
```

Replace both placeholders with the published repository and its full commit SHA. This project has not been published by the setup scripts. The local `uses: ./` form in this project's workflow refers to its own action and cannot simply be copied into a different repository. Require the `security-gate` check through branch protection or a ruleset. Protect workflow and policy changes with required review and code owners.

The local pre-push hook scans each pushed local revision and can reject the local push, but users can bypass hooks. GitHub Actions runs after a push arrives; a required check blocks merging and does not reject Git receive. Server-side push rejection requires a separately administered server hook or hosting feature.

## Isolated demonstration

For a browser-based local lab, see [testing-webapp](testing-webapp/README.md). It is a separate Git repository inside this checkout and is ignored by the parent repository so its deliberate vulnerabilities do not enter the product history.

Create a separate local repository, leaving this project's history untouched:

```sh
python scripts/create_demo.py --destination /path/to/new-security-demo
git-security-gate check --repo /path/to/new-security-demo --revision clean
git-security-gate check --repo /path/to/new-security-demo --revision vulnerable --format json
```

Use the scanner paths from setup if they are not on PATH. The destination must not already exist. The `clean` branch contains a committed local Semgrep policy; `vulnerable` adds `eval()` and a randomly generated synthetic token-shaped string. That string is demonstration data, never a working credential. Expected exit codes are 0 and 1 respectively. The script creates only local commits and configures no remote.

## Extension point

`scan_revision(..., extra_checkers=[...])` accepts callables taking `(snapshot_path, policy)` and yielding `Finding` objects. This is an extension point for future checks, including an AI adapter. No AI model or service is called by the current gate. An adapter must explicitly handle authorization to send code, its model/prompt versions, and the desired blocking policy.

## Development tests

Run unit tests with the installed product:

```sh
python -m unittest discover -s tests -v
```

For real scanner tests, set `RUN_SCANNER_TESTS=1`, `GITLEAKS_BIN`, `SEMGREP_BIN`, and `TRIVY_BIN` to the installed executable paths, then run the same command. The tests use temporary Git repositories and local Semgrep rules, including a real push to a local bare repository. No GitHub account or live credentials are required. The GitHub workflow also runs this suite. Dependency adapter tests use mocked Trivy reports and do not require a live vulnerability database.
