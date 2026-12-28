# GitHub Marketplace Listing — CrossReq for GitHub

## Listing Metadata
- **App Name:** `CrossReq for GitHub`
- **Short Description (≤100 chars):** `Zero-egress ReqIF 1.2 & requirements traceability PR gate for ISO 26262, IEC 62304 & SOC 2.`
- **Primary Category:** `Code quality`
- **Secondary Category:** `Security`
- **Publisher:** `Gilman Apps` (`https://www.gilmanapps.com`)
- **Support URL:** `https://www.gilmanapps.com/support`
- **Support Email:** `support@gilmanapps.com`
- **Privacy Policy URL:** `https://www.gilmanapps.com/privacy`
- **Terms of Service URL:** `https://www.gilmanapps.com/terms`
- **Documentation URL:** `https://www.gilmanapps.com/docs/crossreq-github`

## Detailed Marketplace Overview
Eliminate manual spreadsheet traceability matrices and pass **ISO 26262**, **IEC 62304**, **DO-178C**, and **SOC 2** audits on every pull request — without ever sending proprietary source code or engineering specifications to an external SaaS server.

**CrossReq for GitHub** runs 100% locally inside your GitHub Actions runner to parse **OMG ReqIF 1.2 XML**, `requirements.yml`, and `requirements.json` specifications, map every requirement bidirectionally to implementing source code, unit tests, and Jira issue keys, and block PRs containing orphan requirements, untested safety-critical specs, or dangling code references.

### Why Regulated Engineering Teams Choose CrossReq for GitHub
- **Zero Source-Code Egress:** Pure Node.js runner with `0` external dependencies and a Companion GitHub App with zero `contents` permission.
- **Native ReqIF 1.2 XML Support:** Directly ingests `<SPEC-OBJECT>`, `<SPEC-RELATION>`, and safety criticality attributes from CrossReq for Jira, Polarion, DOORS Next, and Jama Connect — plus Git-native YAML/JSON specs.
- **Safety-Criticality Verification Gate:** Automatically detects `ASIL-A`–`ASIL-D`, `IEC 62304 Class B/C`, `DO-178C DAL-A`–`DAL-C`, and `SIL` attributes and blocks merges when safety-critical requirements lack test coverage.
- **Inline SARIF 2.1.0 & Tamper-Evident Audit Bundles:** Surfaces dangling references directly in PR diffs via GitHub Code Scanning and exports SHA-256 JSON attestations plus formula-safe CSV matrices.
- **Native GitHub Enterprise Billing:** Consolidate procurement on your existing GitHub Enterprise invoice with a 14-day free trial.

## Pricing Plans (14-Day Free Trial · Native GitHub Enterprise Billing)

| Plan | Monthly Price | Billing Model | Included Scope |
| :--- | :---: | :--- | :--- |
| **Free** | `$0 / month` | Free | Free forever for public repositories + full open-runner ReqIF 1.2 Traceability Action |
| **Team** | `$199 / month` | Flat-rate Org | Up to 25 private repositories, ReqIF 1.2 + YAML/JSON traceability gate, SHA-256 JSON & safe CSV bundles |
| **Business** | `$499 / month` | Flat-rate Org | Up to 150 private repositories, ISO 26262 / IEC 62304 / DO-178C safety-critical gates, SARIF Code Scanning upload |
| **Enterprise** | `$799 / month` | Flat-rate Org | Unlimited private repositories, org-wide traceability enforcement, GitHub Enterprise Consolidated Invoice |
| **Per-Seat Enterprise (Optional)** | `$15 / seat / month` | Per-unit | Alternative committer-based pricing for enterprises preferring seat-aligned procurement |

## 5% Flat Commission Unit Economics
- **Team (`$199/mo`):** `$9.95` GitHub fee -> **`$189.05/mo` net Gilman Apps take-home (`95%`)**
- **Business (`$499/mo`):** `$24.95` GitHub fee -> **`$474.05/mo` net Gilman Apps take-home (`95%`)**
- **Enterprise (`$799/mo`):** `$39.95` GitHub fee -> **`$759.05/mo` net Gilman Apps take-home (`95%`)**
- **Per-Seat (`$15/seat/mo`):** `$0.75` GitHub fee -> **`$14.25/seat/mo` net Gilman Apps take-home (`95%`)**
