# osv-scan-action

GitHub Action that scans dependencies for CVEs using [OSV.dev](https://osv.dev). Supports npm, PyPI, Go, Maven, and Cargo. **No account or API key needed.**

## Quick start

```yaml
- name: Scan dependencies for CVEs
  uses: SpiderCob/osv-scan-action@v1
  with:
    fail-on: 'HIGH'
```

The step fails if the OSV.dev API returns a non-2xx status, malformed or missing results, or a result count that differs from the query count, so an incomplete scan is never reported as clean. It also fails without scanning if the `lock` file is missing or is not a file (paths containing `=` are not supported).

## Inputs

| Input | Description | Default |
|---|---|---|
| `fail-on` | Minimum severity to fail: `CRITICAL` \| `HIGH` \| `MEDIUM` \| `LOW` | `HIGH` |
| `ecosystem` | `auto` \| `npm` \| `pypi` \| `go` \| `maven` \| `cargo` | `auto` |
| `lock` | Explicit path to lock file or manifest | `''` |
| `working-directory` | Directory to scan | `'.'` |

## Outputs

| Output | Description |
|---|---|
| `vuln-count` | Total CVEs found |
| `highest-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` (findings without a known severity), or `NONE` (no findings) |
| `summary` | Human-readable summary, e.g. `"2 CRITICAL, 5 HIGH"` |

## Examples

### npm project

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: '20'
- run: npm ci
- uses: SpiderCob/osv-scan-action@v1
  with:
    fail-on: 'HIGH'
```

### Python project

```yaml
- uses: SpiderCob/osv-scan-action@v1
  with:
    lock: 'requirements.txt'
    ecosystem: 'pypi'
    fail-on: 'CRITICAL'
```

### Monorepo — scan multiple manifests

```yaml
- name: Scan frontend
  uses: SpiderCob/osv-scan-action@v1
  with:
    working-directory: './frontend'

- name: Scan backend
  uses: SpiderCob/osv-scan-action@v1
  with:
    lock: './backend/requirements.txt'
    ecosystem: 'pypi'
```

### Use outputs

```yaml
- name: CVE scan
  id: cve
  uses: SpiderCob/osv-scan-action@v1

- name: Comment on PR
  if: github.event_name == 'pull_request'
  uses: actions/github-script@v7
  with:
    script: |
      github.rest.issues.createComment({
        issue_number: context.issue.number,
        owner: context.repo.owner,
        repo: context.repo.repo,
        body: `CVE Scan: ${{ steps.cve.outputs.summary }}`
      })
```

### Combined DLP + CVE workflow

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: CVE scan (free, no account)
        uses: SpiderCob/osv-scan-action@v1
        with:
          fail-on: 'HIGH'

      - name: DLP scan (requires token)
        uses: SpiderCob/dlp-scan-action@v1
        with:
          token: ${{ secrets.SPIDERCOB_TOKEN }}
          fail-on: 'HIGH'
```
