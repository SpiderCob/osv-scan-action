# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks
- In `action.yml`, preserve the composite action contract: `fail-on` defaults to `HIGH`, `ecosystem` to `auto`, `lock` to empty, and `working-directory` to `.`. Verify the `scan` step runs in the selected directory, omits `--ecosystem` for `auto`, and passes explicit lock paths intact, including paths with spaces.
- Keep inputs in the Bash step's environment rather than interpolating them into `run:`. Pass scanner flags via the quoted `"${ARGS[@]}"` array expansion and quote temporary paths. Keep the `spidercob-osv` install version pinned, isolated from the scanned project, and installed with lifecycle scripts disabled (`--ignore-scripts`); check cleanup on success and failure.
- Verify `fail-on` is forwarded to the scanner and the action exits with the JSON scan's status, not the status of the human-readable rerun. For scan changes, smoke-test findings below and at the selected threshold and check a scanner error is not reported as a successful scan.
- Check that `vuln_count`, `highest_severity`, and `summary` written to `$GITHUB_OUTPUT` still map to the public `vuln-count`, `highest-severity`, and `summary` outputs. Cover mixed severities, no findings (`NONE`), and malformed JSON; keep summary values on a single line.
- Keep README input defaults, output names, and examples aligned with `action.yml`, including the Node.js/npm requirement. Treat scanner summaries as data in consuming workflows; do not interpolate them into `run:` or `script:` source.
- There is no checked-in workflow or test suite. For action changes, run `bash -n` and ShellCheck against the extracted `scan` script, and smoke-test a caller using `uses: ./` with Node.js and access to OSV.dev. Check both outputs and workflow status.
