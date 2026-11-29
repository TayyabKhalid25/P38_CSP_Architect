# CSP Architect: Browser Security Header Workbench (Proposal 38)

[![CI](https://github.com/TayyabKhalid25/P38_CSP_Architect/actions/workflows/ci.yml/badge.svg)](https://github.com/TayyabKhalid25/P38_CSP_Architect/actions/workflows/ci.yml)

**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**Runtime:** Node.js `>= 22.5.0`, Express, `node:sqlite`, Vanilla ES6+ SPA

---

## 1. Overview

CSP Architect is a local browser security header workbench that crawls approved local web applications, evaluates HTTP response headers against 10 weighted rules, synthesizes least-privilege Content Security Policy (CSP) headers and companion protections (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), collects simulated and browser W3C violation reports, scores before/after security posture, and exports deployment-ready configuration artifacts.

### 6-Stage Security Pipeline (`FR-1` to `FR-6`)

1. **`FR-1` Local Crawler (`src/engine/crawler.js`):** Enforces pre-fetch host and TCP port allowlists (`localhost` / `127.0.0.1`), parses HTML DOM with Cheerio, computes SHA-256 hashes for inline scripts and styles, and detects `eval()` and DOM XSS sinks.
2. **`FR-2` Header Analysis (`src/engine/headerAnalyzer.js`):** Parses existing CSP directives and evaluates 10 weighted security rules (`HDR-CSP-PRESENT` through `HDR-REFERRER-POLICY`).
3. **`FR-3` Least-Privilege CSP Builder (`src/engine/cspBuilder.js`):** Synthesizes strict CSP directives (`strict-hash`, `nonce`, or `strict-origin` modes) plus companion headers.
4. **`FR-4` Violation-Report Collector (`src/engine/violationCollector.js`):** Simulates policy enforcement against discovered DOM resources and normalizes W3C browser `csp-report` telemetry from `/fixtures/sandbox-frame`.
5. **`FR-5` Before/After Score (`src/engine/scorer.js`):** Computes 0–100 scores, letter grades (`A`–`F`), active vulnerability penalties, and threshold checks (`passScoreThreshold`, `criticalWarningThreshold`).
6. **`FR-6` Downloadable Configuration (`src/engine/exporter.js`):** Generates Raw HTTP Response Header Blocks (`.txt`) and Sanitized JSON Evidence Reports (`.json`) scrubbed with `redactSensitiveData()`.

---

## 2. Team Members & Module Ownership

| Team Member | Role | Branch | Owned Modules |
| :--- | :--- | :--- | :--- |
| **Tayyab Khalid** | Team Lead, QA, Automation & Docs | `feat/tayyab-qa-automation-docs` | `tests/*`, `scripts/run_evaluation.js`, `README.md`, `Docs/*`, `server.js`, `src/contracts/schemas.js` |
| **Abdul Nafay Khan Burki** | Backend, Auth, RBAC, CSRF & SQLite | `feat/nafay-backend-auth` | `src/app.js`, `src/db/database.js`, `src/repositories/repo.js`, `src/middleware/security.js`, `src/routes/auth.js`, `src/routes/admin.js`, `src/routes/audit.js` |
| **Muhammad Ibrahim Alam** | 6-Stage Security Engine & Fixtures | `feat/ibrahim-security-engine` | `src/engine/*`, `src/fixtures/fixturesRouter.js`, `src/routes/engine.js` |
| **Fasih Ur Rehman** | Workbench UI, Reports & Comparison | `feat/fasih-frontend-ui` | `public/*`, `src/routes/reports.js` |

---

## 3. Setup, Execution & Tests

```bash
# Install dependencies
npm install

# Start the workbench server (http://localhost:3000)
npm start

# Run automated test suites (19 tests: Baseline, T1-T6, T-final)
npm test

# Run standalone CLI evaluation benchmark
npm run eval
```

---

## 4. Login Accounts (RBAC)

No credentials or auto-fill helpers appear on the login page. Enter one of the seeded accounts manually at `http://localhost:3000`:

| Role | Username | Password | Access Level |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@CSP2026!` | Full pipeline, exports, Admin allowlist/port/rule/threshold config, and Append-Only Audit Log viewer. |
| **Operator** | `operator` | `Operator@CSP2026!` | 6-stage pipeline execution, live sandbox, `T1`–`T6` evaluation suite, run comparison, and `.txt`/`.json` exports. |
| **Viewer** | `viewer` | `Viewer@CSP2026!` | Read-only access to workflow run history and comparison (`403 ERR_AUTH_FORBIDDEN` on crawl/export/admin routes). |

---

## 5. Documentation Index (`Docs/`)

- [`Docs/FINAL_REPORT.docx`](Docs/FINAL_REPORT.docx) — Full detailed academic report with embedded `.png` diagrams and web page screenshots.
- [`Docs/FINAL_REPORT.md`](Docs/FINAL_REPORT.md) — Executive summary and requirements traceability matrix.
- [`Docs/ARCHITECTURE_AND_DFD.md`](Docs/ARCHITECTURE_AND_DFD.md) — 5-Layer architecture, DFD (`TB-1`–`TB-4`), pipeline sequence, and database ERD diagrams.
- [`Docs/THREAT_MODEL.md`](Docs/THREAT_MODEL.md) — 10-Threat STRIDE matrix mapped to code controls and tests.
- [`Docs/TEST_PLAN_AND_RESULTS.md`](Docs/TEST_PLAN_AND_RESULTS.md) — `Baseline`, `T1`–`T6`, and `T-final` evaluation results (`100%` coverage, `0%` FP/FN).
- [`Docs/USER_AND_ADMIN_GUIDE.md`](Docs/USER_AND_ADMIN_GUIDE.md) — Operating manual and recovery procedures.
- [`Docs/LIMITATIONS_AND_ETHICS.md`](Docs/LIMITATIONS_AND_ETHICS.md) — Technical boundaries and defensive allowlist guardrails.
- [`Docs/DEMO_SCRIPT_15MIN.md`](Docs/DEMO_SCRIPT_15MIN.md) — 15-minute live demonstration walkthrough.
