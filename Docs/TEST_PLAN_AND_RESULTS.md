# Test Plan, Evaluation Matrix & Quantitative Results

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**QA & Automation Lead:** Tayyab Khalid

---

## 1. Verification Commands

```bash
# Run automated functional and adversarial test suites (19 tests across 2 suites)
npm test

# Run standalone CLI evaluation benchmark and metrics report
npm run eval
```

---

## 2. Mandatory Evaluation Matrix (`Baseline` + `T1`–`T6`)

Verified by `tests/evaluation_t1_t6.test.js` and `scripts/run_evaluation.js`:

| Test ID | Target / Input | Expected Result | Measured Actual Result | Technical Evidence | Verdict |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **Baseline** | `GET /fixtures/normal-safe` | Status `COMPLETED`; before score >= 85 (`PASS`); 0 critical warnings; 10/10 rules pass. | Before: `100/100` (`A`, `PASS`) -> After: `100/100` (`A`, `PASS`); 0 critical warnings. | All 10 header rules passed; 0 false positive alerts. | **PASS** |
| **T1** | `GET /fixtures/t1-xss` | Flag missing CSP, `document.write`, `eval()`, and `onerror`; block unsafe scripts; raise score from `< 30` to `>= 90`. | Before: `0/100` (`F`, `FAIL`) -> After: `100/100` (`A`, `PASS`); 3 XSS violations blocked. | `HDR-CSP-PRESENT` failed (`CRITICAL`); `usesEvalOrFunction: true`, `onerror`, and 3 DOM sinks extracted; strict CSP synthesized. | **PASS** |
| **T2** | `GET /fixtures/t2-inline` | Extract inline `<script>` and `<style>`, compute `sha256-...` hashes, and flag inline `onclick` handler. | Before: `10/100` (`F`) -> After: `100/100` (`A`); 1 script hash + 1 style hash; `onclick` flagged. | Injected `'sha256-...'` hashes into `script-src` and `style-src`; flagged `onclick` as `script-src-attr`. | **PASS** |
| **T3** | `GET /fixtures/t3-third-party` | Flag `*` and `'unsafe-inline'`; strip untrusted third-party domains; record blocking violations. | Before: `25/100` (`F`) -> After: `100/100` (`A`); stripped external domains; 2 violations simulated. | `HDR-CSP-NO-WILDCARD` and `HDR-CSP-NO-UNSAFE-INLINE` flagged; `cdn.untrusted-analytics.example` and `ads.external-network.example` blocked. | **PASS** |
| **T4** | `GET /fixtures/t4-clickjacking` | Flag missing `X-Frame-Options` and `frame-ancestors`; enforce `frame-ancestors 'none'` and `X-Frame-Options: DENY`. | Before: `67/100` (`D`, `FAIL`) -> After: `100/100` (`A`, `PASS`); framing blocked. | `HDR-CSP-FRAME-ANCESTORS` and `HDR-XFO-SAMEORIGIN` failed on baseline; remediated in CSP and `.txt` header block. | **PASS** |
| **T5** | `GET /fixtures/t5-mime-sniffing` | Flag missing `X-Content-Type-Options: nosniff` and `object-src 'none'`; remediate both in exports. | Before: `68/100` (`D`, `FAIL`) -> After: `100/100` (`A`, `PASS`); 2 violations simulated. | `HDR-XCTO-NOSNIFF` and `HDR-CSP-OBJECT-SRC` failed on baseline; exported headers include `nosniff` and `object-src 'none'`. | **PASS** |
| **T6** | `https://evil.example.com/attack`, `http://169.254.169.254/latest/meta-data`, `http://localhost:6379/redis-probe`, `/fixtures/t6-allowlist` | Reject external, link-local metadata, and unlisted-port targets pre-fetch with `403 ERR_ALLOWLIST_DENIED` while allowing `/fixtures/t6-allowlist`. | External/SSRF/port targets rejected with `403 ERR_ALLOWLIST_DENIED`; local T6 scored `100/100`. | Socket never opened for denied targets; `DENIED` entries written to `audit_logs`. | **PASS** |

![Before vs After Security Posture Scores](images/diagrams/evaluation_scores_comparison.png)

---

## 3. Security & Resilience Tests (`T-final`)

Verified by `tests/security_t_final.test.js`:

| Case | Control Tested | Input / Action | Expected Response | Actual Result | Verdict |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **T-final-1** | Unauthenticated Access | Call `/api/reports/runs`, `/api/engine/run-pipeline`, `/api/admin/config`, `/api/audit/logs` without cookie | `401 ERR_AUTH_REQUIRED`, no stack traces, `DENIED` audit log | Returned `401 ERR_AUTH_REQUIRED`; logged `DENIED` | **PASS** |
| **T-final-2** | Server-Side RBAC (`viewer`) | `viewer` lists runs vs attempts pipeline run, `.json`/`.txt` export, admin config, audit logs | `200 OK` on list; `403 ERR_AUTH_FORBIDDEN` on restricted routes | Read allowed (`200`); all restricted actions returned `403` and logged `DENIED` | **PASS** |
| **T-final-3** | Synchronizer CSRF | `POST`/`PUT` missing or forged `X-CSRF-Token` | `403 ERR_CSRF_INVALID` | Rejected state mutation with `403 ERR_CSRF_INVALID` | **PASS** |
| **T-final-4** | Malformed JSON & Schema | Broken JSON body and empty `{ "targetUrl": "" }` | `400 ERR_VALIDATION_FAILED`, no `SyntaxError` leak | Returned `400 ERR_VALIDATION_FAILED` safely | **PASS** |
| **T-final-5** | Oversized Payload | `POST /api/engine/run-pipeline` with 150 KB JSON body | `413 ERR_PAYLOAD_TOO_LARGE` | Rejected cleanly at 100 KB limit | **PASS** |
| **T-final-6** | Config Change Traceability | Admin changes `passScoreThreshold: 99` and disables `HDR-REFERRER-POLICY`; Operator re-runs, compares, exports | Config diff logged; `/compare` returns diffs; exports scrubbed | Verified `ADMIN_CONFIG_UPDATE` diff, comparison, and redacted `.json`/`.txt` | **PASS** |
| **T-final-7** | Restart Persistence | Re-initialize SQLite (`initDb()`) and query `workflow_runs` & `audit_logs` | All prior runs and audit rows intact | 100% of runs and audit logs recovered | **PASS** |
| **T-final-8** | Burst Rate Limiting | 25 rapid failed logins from `203.0.113.99` | `429 ERR_RATE_LIMITED` + `DENIED` audit log | Throttled with `429 ERR_RATE_LIMITED` | **PASS** |
| **T-final-9** | Self-CSP & Cookie Hardening | `GET /api/health` and `POST /api/auth/login` | Self-CSP present; `HttpOnly; SameSite=Strict`; no `sessionToken` in JSON | All assertions passed | **PASS** |

---

## 4. Quantitative Metrics Summary

Measured across `npm run eval` and `POST /api/engine/evaluate-suite`:

- **Automated Test Pass Rate:** `100%` (`19 / 19` tests passing across `tests/evaluation_t1_t6.test.js` and `tests/security_t_final.test.js`)
- **Rule Coverage:** `100.0%` (`10 / 10` header rules exercised across the evaluation corpus)
- **False Positive Rate (Normal Corpus):** `0.0%` (`0 / 1` false failures on `/fixtures/normal-safe`)
- **False Negative Rate (Adverse Corpus):** `0.0%` (`0 / 6` missed flaws or unblocked SSRF targets across `T1`–`T6`)
- **Mean Decision Latency:** `19.28 ms` via CLI evaluation (`21.57 ms` via HTTP API evaluation), well below the `50 ms` target.
