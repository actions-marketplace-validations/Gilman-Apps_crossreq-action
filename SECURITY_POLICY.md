# Security & Privacy Policy — CrossReq for GitHub

**Publisher:** Gilman Apps  
**Website:** https://www.gilmanapps.com  
**Security & Support Contact:** support@gilmanapps.com  
**Privacy Policy:** https://www.gilmanapps.com/privacy  
**Terms of Service:** https://www.gilmanapps.com/terms

## 1. Zero-Source-Code-Egress Execution
- `apps/crossreq-github/src/runner.mjs` parses ReqIF 1.2 XML, YAML/JSON requirements specs, source code, and test files exclusively inside your GitHub Actions runner.
- Zero external runtime npm dependencies; zero outbound HTTP/socket connections; zero third-party AI or SaaS transmission of specifications or source code.
- The companion GitHub App (`github-app-manifest.json`) intentionally omits `contents` permission so GitHub itself blocks repository file reads by the App.

## 2. Zero-PII Marketplace Billing & Webhooks
- All webhook deliveries are verified via fail-closed **HMAC-SHA256 (`X-Hub-Signature-256`)** using `crypto.timingSafeEqual`.
- The entitlement store retains only a one-way SHA-256 hash of numeric GitHub `account.id`, plan ID, unit count, trial state, and effective date — never emails, logins, source code, or requirements text.

## 3. Tamper-Evident & Formula-Safe Evidence Artifacts
- Traceability reports (`crossreq-traceability.json`) are hashed deterministically using canonical recursively key-sorted JSON and Node.js native SHA-256 (`attestationSha256`).
- Audit history arrays enforce deterministic newest-first ordering using a strict `>` timestamp comparator so same-millisecond updates preserve index `0` as the latest entry.
- All CSV traceability matrices (`crossreq-matrix.csv`) neutralize spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, and leading-whitespace bypasses) with RFC-4180 quoting.

## 4. Vulnerability Disclosure
Report security issues directly to `support@gilmanapps.com`. Gilman Apps responds within 24 hours.
