# CrossReq for GitHub — ReqIF 1.2 & Requirements Traceability Gate

**Publisher:** Gilman Apps (`https://www.gilmanapps.com` · `support@gilmanapps.com`)

CrossReq for GitHub delivers **zero-source-egress bidirectional requirements traceability** directly inside your GitHub Actions runner — parsing **OMG ReqIF 1.2 XML**, `requirements.yml`, and `requirements.json` specifications and mapping every requirement to source code, unit tests, and Jira keys for **ISO 26262**, **IEC 62304**, **DO-178C**, and **SOC 2** audits.

## Zero-Source-Egress Guarantee
- **GitHub Action (`action.yml`):** Executes 100% locally inside your GitHub-hosted or self-hosted runner using pure Node.js 20/24 ESM built-ins (`0` external npm dependencies, `0` outbound network requests).
- **Companion GitHub App (`github-app-manifest.json`):** Requests strictly `checks: write`, `statuses: write`, `pull_requests: read`, and `metadata: read`. It never requests `contents` permission and never reads, clones, or stores your source code or requirements specs.

## Core Capabilities
1. **Native ReqIF 1.2 XML + YAML/JSON Spec Parsing:** Ingests `<SPEC-OBJECT>`, `<SPEC-RELATION>`, and safety criticality enumerations (`ASIL-A`–`ASIL-D`, `IEC 62304 Class B/C`, `DO-178C DAL-A`–`DAL-C`, `SIL-1`–`SIL-4`, `Critical`/`High`) from ReqIF 1.2 XML exports (CrossReq for Jira, Polarion, IBM DOORS Next, Jama Connect) as well as `requirements.yml` and `requirements.json`.
2. **Bidirectional Requirement ↔ Source Code ↔ Unit Test Matrix:** Scans repository source and test files locally for `@req`, `@verifies`, `REQ-*`, `SPEC-*`, and Jira issue keys (`[A-Z]{2,10}-\d+`) with exact file and line numbers.
3. **Automated Compliance PR Blocking:**
   - Flags **orphan requirements** with zero implementing source code (`GILMAN-REQ-001`).
   - Flags **untested safety-critical requirements** lacking verification test coverage (`GILMAN-REQ-002`).
   - Flags **dangling code references** pointing to unknown or deleted requirement IDs (`GILMAN-REQ-004`).
4. **Auditor-Ready Evidence Artifacts:** Emits **SARIF 2.1.0** (`crossreq.sarif`) for inline GitHub Code Scanning PR annotations, deterministic **SHA-256 tamper-evident traceability JSON** (`crossreq-traceability.json`), formula-injection-neutralized **RFC-4180 CSV** (`crossreq-matrix.csv`), and a rich **GitHub Step Summary**.

## Quickstart Workflow
```yaml
name: CrossReq Traceability Gate
on:
  pull_request:
    types: [opened, synchronize, reopened]

jobs:
  crossreq:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Run CrossReq ReqIF 1.2 & Traceability Gate
        uses: Gilman-Apps/crossreq-action@v1
        with:
          scan-dir: '.'
          spec-paths: 'specs/safety-requirements.reqif,specs/requirements.yml'
          standards: 'ISO 26262,IEC 62304,DO-178C,SOC 2'
          require-all-implemented: 'true'
          require-safety-critical-tested: 'true'
          fail-on-dangling-refs: 'true'
          repository: ${{ github.repository }}
          pr-number: ${{ github.event.pull_request.number }}
          head-sha: ${{ github.event.pull_request.head.sha }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: crossreq-reports/crossreq.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: crossreq-traceability-evidence
          path: crossreq-reports/
```

## Annotating Code & Unit Tests
```js
// @req REQ-001 (JIRA: MED-104) — Enforce dual-channel watchdog cutoff within 50ms
export function triggerWatchdogCutoff(latencyMs) {
  return latencyMs > 50;
}
```
```js
// @verifies REQ-001 — IEC 62304 Class C unit test
test('REQ-001 watchdog triggers above 50ms', () => {
  assert.equal(triggerWatchdogCutoff(55), true);
});
```

## Pricing (GitHub Marketplace Native Billing)
- **Free:** Free forever for public repositories + unlimited open-runner GitHub Action usage.
- **Team (`$199/mo`):** Up to 25 private repositories, ReqIF 1.2 & YAML/JSON PR gate, SHA-256 traceability bundles.
- **Business (`$499/mo`):** Up to 150 private repositories, ISO 26262 / IEC 62304 / DO-178C safety-criticality matrix & SARIF Code Scanning upload.
- **Enterprise (`$799/mo`):** Unlimited private repositories, org-wide branch-protection enforcement, GitHub Enterprise Consolidated Invoice billing (or optional `$15/seat/mo`).
