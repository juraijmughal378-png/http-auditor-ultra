# Changelog

All notable changes to HTTP Auditor Ultra are documented here.
Entries for the v5.x series are collected from the README "What's new" sections.

## v5.3.0

- **Report output restyled to match the menu** — boxed target header with the score bar, ruled severity sections ([HIGH]/[MEDIUM]/[LOW]/[INFO]) with counts, and a boxed summary. Same findings, much better face.

## v5.2.0

- **Interactive menu mode** — run `http-auditor-ultra` with no arguments and you get the big banner and a numbered menu (Full Audit, Quick Audit, CORS, CVE, Deep Scan, multi-target file, About). Same engine, friendlier face.

## v5.1.0

- **Full terminal report** — the CLI now prints the complete audit in the terminal: score bar and grade, every actionable finding grouped by severity with its evidence and fix, and a summary footer. The old one-line output is still available with `--quiet`.

## v5.0.0

Ground-up rebuild against what the security community expects from an auditor in 2026:

- **Deep CSP scoring, not presence checks** — the policy is parsed directive-by-directive (`unsafe-inline` −20, `unsafe-eval` −10, Report-Only counts as missing, nonces/`strict-dynamic` credited), in the MDN HTTP Observatory tradition.
- **Active CORS probing** with hostile origins (attacker origin, `null`, lookalikes) and credential-reflection detection.
- **Soft-404-calibrated path discovery** — the scanner first learns what "not found" looks like on your target, so custom error pages no longer produce phantom findings.
- **CVE matching rebuilt** — OSV.dev version queries + CISA KEV flagging, deduplicated by canonical CVE id, and every match labelled *version-inferred*.
