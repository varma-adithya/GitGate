# Vendored Semgrep CI rules

`semgrep-ci.json` contains all 160 rules returned by https://semgrep.dev/c/p/ci on 2026-12-15 using Semgrep/1.188.0 as the User-Agent. Rule IDs, patterns and metadata are preserved. The registry response also contained `missed: 1579`; this snapshot includes the returned rules, not unavailable rules. Local loading removes registry availability from each self scan and makes rule changes reviewable.

Original response SHA-256: `2a690cecf319fd7af85989d6c21908689ab4312632f520510534113bc0be71fd`.

Each rule metadata identifies the Semgrep Rules License v1.0: https://semgrep.dev/legal/rules-license. Original authorship, source links and license metadata remain in each rule. Review the license before redistribution or use outside its permitted scope.

To refresh, download the same registry endpoint using the supported Semgrep version, review the returned rule changes and metadata, preserve all returned rules, and validate the local configuration and repository scan before updating this file and provenance. The repository policy explicitly selects this snapshot; the tool default remains `p/ci` for other repositories.
