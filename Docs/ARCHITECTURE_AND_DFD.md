# System Architecture & Data-Flow Specification

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**Team:** Tayyab Khalid, Abdul Nafay Khan Burki, Muhammad Ibrahim Alam, Fasih Ur Rehman

---

## 1. Five-Layer Architecture

CSP Architect separates presentation, access control, policy synthesis, relational persistence, and local evaluation fixtures into five distinct layers. Security enforcement lives on the server and inside the engine rather than in browser code.

![Five-Layer System Architecture](images/diagrams/system_architecture_5layer.png)

| Layer | Responsibility | Key Modules |
| :--- | :--- | :--- |
| **Layer 1: Browser Interface** | Renders the manual sign-in screen, 6-stage workbench controls, live CSP violation sandbox iframe, run history comparison view, and admin console. | `public/index.html`, `public/css/styles.css`, `public/js/app.js` |
| **Layer 2: API & Security Gateway** | Applies self-protecting CSP and companion headers, enforces 100 KB payload limits, throttles sensitive routes, checks SHA-256 sessions, enforces server-side RBAC, verifies CSRF tokens, and scrubs stack traces. | `src/app.js`, `src/middleware/security.js`, `src/routes/auth.js`, `src/routes/admin.js`, `src/routes/audit.js`, `src/routes/engine.js`, `src/routes/reports.js` |
| **Layer 3: Security Engine (`FR-1` to `FR-6`)** | Validates local host and port allowlists, parses HTML DOM and computes SHA-256 hashes, evaluates 10 weighted header rules, builds least-privilege CSP headers, simulates and normalizes violations, scores posture, and exports sanitized bundles. | `src/engine/crawler.js`, `src/engine/headerAnalyzer.js`, `src/engine/cspBuilder.js`, `src/engine/violationCollector.js`, `src/engine/scorer.js`, `src/engine/exporter.js`, `src/engine/index.js` |
| **Layer 4: Data Store & Audit Trail** | Persists users, hashed sessions, configuration, workflow runs, violation reports, and append-only audit events via parameterized `node:sqlite` queries and recursive secret redaction. | `src/db/database.js`, `src/repositories/repo.js`, `src/contracts/schemas.js` |
| **Layer 5: Target Fixtures & QA Harness** | Serves controlled local vulnerable and hardened HTML pages under `/fixtures/*` and runs automated `node:test` and CLI evaluation benchmarks. | `src/fixtures/fixturesRouter.js`, `tests/evaluation_t1_t6.test.js`, `tests/security_t_final.test.js`, `scripts/run_evaluation.js` |

---

## 2. Data-Flow Diagram & Trust Boundaries

Requests, credentials, CSRF tokens, crawled HTML documents, and sanitized audit entries cross four trust boundaries (`TB-1` through `TB-4`).

![Data-Flow Diagram with Trust Boundaries TB-1 to TB-4](images/diagrams/dfd_trust_boundaries.png)

### Trust Boundary Controls

1. **`TB-1 -> TB-2` (Untrusted Browser Client to Express API Gateway):**
   - `express.json({ limit: '100kb' })` drops oversized bodies with `413 ERR_PAYLOAD_TOO_LARGE`.
   - `createRateLimiter` throttles login bursts and engine calls (`429 ERR_RATE_LIMITED`), honoring `X-Forwarded-For` only from loopback sockets.
   - `attachSession` and `requireAuth` resolve `csp_session` cookies against SHA-256 hashes in SQLite (`401 ERR_AUTH_REQUIRED`).
   - `requireRole` gates routes by role (`admin`, `operator`, `viewer`), returning generic `403 ERR_AUTH_FORBIDDEN` denials.
   - `verifyCsrf` checks `X-CSRF-Token` on state-changing requests (`403 ERR_CSRF_INVALID`).
2. **`TB-2 -> TB-3` (API Gateway to Dedicated Security Engine):**
   - Only `operator` and `admin` sessions reach pipeline execution endpoints.
   - Active `system_config` values (host allowlist, allowed TCP ports, thresholds, rule toggles, and weights) are read from SQLite before each run.
3. **`TB-3 -> TB-4` (Crawler Engine to Local Target Fixtures):**
   - `validateTargetUrl()` parses the URL prior to any socket connection, restricts schemes to `http:` and `https:`, bans embedded URL credentials, checks `hostname` against `systemConfig.allowlist`, and checks the effective TCP port against `systemConfig.allowedPorts`.
   - Violations fail closed with `403 ERR_ALLOWLIST_DENIED` and log a `DENIED` audit row.
4. **`TB-2 / TB-3 -> TB-4` (Application & Engine to SQLite Storage):**
   - Every query uses bound `?` parameters via `DatabaseSync`.
   - `redactSensitiveData()` scrubs passwords, secrets, tokens, cookies, and authorization headers before saving `audit_logs` or exporting JSON reports.
   - `audit_logs` is append-only (`INSERT` only; no `UPDATE` or `DELETE` methods exist in `src/repositories/repo.js`).

---

## 3. End-to-End 6-Stage Pipeline Sequence

Each pipeline run passes validated, normalized outputs sequentially from `FR-1` through `FR-6` before persisting results and audit records.

![6-Stage Pipeline Execution Sequence](images/diagrams/pipeline_sequence_fr1_fr6.png)

---

## 4. Relational Database Schema

The workbench stores operational state and audit evidence in six SQLite tables managed by `src/db/database.js` and `src/repositories/repo.js`.

![SQLite Relational Schema and Audit ERD](images/diagrams/database_erd.png)
