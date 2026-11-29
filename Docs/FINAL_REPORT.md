# Final Academic Report — Proposal 38: CSP Architect

**Project Title:** CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**Full Report (Word Document):** [`Docs/FINAL_REPORT.docx`](FINAL_REPORT.docx)

**Team Members & Module Ownership:**
- **Tayyab Khalid (Team Lead, QA, Automation & Documentation):** `tests/*`, `scripts/run_evaluation.js`, `README.md`, `Docs/*`, `server.js`, `src/contracts/schemas.js`
- **Abdul Nafay Khan Burki (Backend, SQLite, Auth, RBAC, CSRF & Audit):** `src/app.js`, `src/db/database.js`, `src/repositories/repo.js`, `src/middleware/security.js`, `src/routes/auth.js`, `src/routes/admin.js`, `src/routes/audit.js`
- **Muhammad Ibrahim Alam (6-Stage Security Engine & Local Target Fixtures):** `src/engine/*`, `src/fixtures/fixturesRouter.js`, `src/routes/engine.js`
- **Fasih Ur Rehman (Workbench UI, Reporting & Comparison):** `public/*`, `src/routes/reports.js`

---

## 1. Executive Summary

Missing or permissive browser security headers (such as `Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'`) expose web applications to Cross-Site Scripting (XSS), Clickjacking, untrusted third-party script execution, and MIME-confusion attacks. Manual policy authoring frequently breaks legitimate inline scripts or leaves wildcards intact.

**CSP Architect** implements an authenticated, role-governed 6-stage workbench that crawls allowlisted local web applications (`FR-1`), evaluates headers against 10 weighted rules (`FR-2`), synthesizes least-privilege CSP policies with SHA-256 hashes or nonces (`FR-3`), simulates and collects real browser W3C violation reports (`FR-4`), computes explainable before/after posture scores (`FR-5`), and exports deployment-ready `.txt` HTTP header blocks and sanitized `.json` evidence bundles (`FR-6`).

> For the full academic report containing all architecture diagrams, SQLite schema, 10-rule matrix, STRIDE threat model, 12 web UI screenshots, evaluation data, and audit/export excerpts, see [`Docs/FINAL_REPORT.docx`](FINAL_REPORT.docx).

![Data-Flow Diagram with Trust Boundaries](images/diagrams/dfd_trust_boundaries.png)

---

## 2. Requirements Traceability (`FR-1` to `FR-6`)

| Requirement | Stage | Implementation | Automated Verification | Persistence & Audit Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **FR-1** | Local Crawler & Hash Extractor | `src/engine/crawler.js` | `tests/evaluation_t1_t6.test.js` (`Baseline`, `T1`, `T2`, `T6`) | Logs `DENIED` on external hosts or unlisted ports; saves `crawlResult` in `workflow_runs`. |
| **FR-2** | Header Analysis (10 Rules) | `src/engine/headerAnalyzer.js` | `tests/evaluation_t1_t6.test.js` (`Baseline`, `T1`–`T5`) | Outputs rule `passed`, `severity`, `weight`, `reason`, `evidence`, and `remediation`. |
| **FR-3** | Least-Privilege CSP Builder | `src/engine/cspBuilder.js` | `tests/evaluation_t1_t6.test.js` (`T1`–`T5`, `Nonce/Framing`) | Produces `default-src 'self'`, SHA-256 hashes or nonces, `frame-ancestors`, `object-src 'none'`, and companion headers. |
| **FR-4** | Violation-Report Collector | `src/engine/violationCollector.js` | `tests/evaluation_t1_t6.test.js` (`T1`–`T3`, `CSP Report`) | Persists simulated and W3C browser `csp-report` events in `violation_reports`. |
| **FR-5** | Before/After Posture Score | `src/engine/scorer.js` | `tests/evaluation_t1_t6.test.js` (`Baseline`, `T1`–`T5`) | Computes `before.score`, `after.score`, grades (`A`–`F`), `criticalWarning`, `delta`, and rule breakdown. |
| **FR-6** | Downloadable Configuration | `src/engine/exporter.js`, `src/routes/reports.js` | `tests/security_t_final.test.js` (`Test 2`, `Test 6`) | Exports `.txt` HTTP headers and `.json` evidence scrubbed by `redactSensitiveData()`. |

---

## 3. Evaluation Highlights

- **Automated Tests (`npm test`):** `19 / 19` passing (`100%`) across `tests/evaluation_t1_t6.test.js` and `tests/security_t_final.test.js`.
- **Rule Coverage:** `100.0%` (`10 / 10` security header rules exercised).
- **False Positive Rate:** `0.0%` (`0` false failures on `/fixtures/normal-safe`; baseline `100/100`).
- **False Negative Rate:** `0.0%` (`0` missed flaws or unblocked SSRF targets across `T1`–`T6`).
- **Mean Decision Latency:** `19.28 ms` via CLI evaluation (`21.57 ms` via HTTP API suite).

![Evaluation Scores Comparison](images/diagrams/evaluation_scores_comparison.png)
