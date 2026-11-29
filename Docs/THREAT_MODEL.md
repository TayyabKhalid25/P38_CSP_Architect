# STRIDE Threat Model & Mitigation Matrix

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**Lead Author:** Tayyab Khalid

---

## 1. Methodology & Request Gate Pipeline

We evaluated all four trust boundaries (`TB-1` to `TB-4`) using Microsoft's STRIDE framework (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege). Every threat maps to a server-side control, an append-only audit event, and an automated test.

![Request Security Gates and RBAC Matrix](images/diagrams/rbac_and_security_gates.png)

---

## 2. Threat Catalog (10 Threats)

| ID | STRIDE Category | Threat Scenario | Boundary & Module | Mitigation Control | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-01** | Elevation of Privilege / SSRF | Attacker submits an external domain (`https://evil.example.com/attack`), cloud metadata IP (`http://169.254.169.254/latest/meta-data`), or unlisted local port (`http://localhost:6379/redis-probe`). | `TB-3 -> TB-4` (`src/engine/crawler.js`) | `validateTargetUrl()` checks `http:`/`https:`, rejects embedded credentials, enforces `systemConfig.allowlist` (`localhost`, `127.0.0.1`), and enforces `systemConfig.allowedPorts` (`3000`, `4000`, `8080`) prior to `fetch()`. Returns `403 ERR_ALLOWLIST_DENIED` and logs `DENIED`. | `tests/evaluation_t1_t6.test.js` (`T6`) |
| **TM-02** | Spoofing | Unauthenticated caller probes protected endpoints or brute-forces `/api/auth/login`. | `TB-1 -> TB-2` (`src/middleware/security.js`, `src/routes/auth.js`) | Passwords hashed with `bcryptjs` (cost 10); session tokens hashed with SHA-256 in SQLite (2h TTL); cookies set `HttpOnly; SameSite=Strict` with raw token omitted from JSON; `requireAuth` returns `401 ERR_AUTH_REQUIRED`; login uses loopback-aware rate limiting (`429 ERR_RATE_LIMITED`). | `tests/security_t_final.test.js` (`Test 1`, `Test 8`, `Test 9`) |
| **TM-03** | Elevation of Privilege | A `viewer` account tries to run scans, download `.txt`/`.json` exports, edit config, or read audit logs. | `TB-1 -> TB-2` (`src/middleware/security.js`, `src/routes/*`) | `requireRole(['admin', 'operator'])` protects engine and export routes; `requireRole(['admin'])` protects `PUT/POST /api/admin/config` and `GET /api/audit/logs`. Unauthorized roles receive generic `403 ERR_AUTH_FORBIDDEN` and generate `DENIED` audit logs. | `tests/security_t_final.test.js` (`Test 2`) |
| **TM-04** | Tampering (CSRF) | Malicious site triggers cross-site `POST` or `PUT` against an active browser session. | `TB-1 -> TB-2` (`src/middleware/security.js`, `src/routes/auth.js`) | `verifyCsrf` requires `X-CSRF-Token` matching the session `csrf_token` on all state-changing calls (`403 ERR_CSRF_INVALID`), paired with `SameSite=Strict` cookies. | `tests/security_t_final.test.js` (`Test 3`, `Test 9`) |
| **TM-05** | Tampering / DOM XSS | Crawled HTML contains `<script>eval(...)</script>`, `document.write()`, or `onerror="..."` that could execute when findings render in the UI. | `TB-3 -> TB-1` (`src/app.js`, `public/js/app.js`) | `src/app.js` delivers a self-protecting `Content-Security-Policy` (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self'`). Frontend renders untrusted strings through `escapeHtml()` and `textContent`. | `tests/evaluation_t1_t6.test.js` (`T1`, `T2`), `tests/security_t_final.test.js` (`Test 9`) |
| **TM-06** | Repudiation | User denies lowering thresholds, disabling rules, or probing restricted endpoints, or attempts to erase logs. | `TB-2 -> TB-4` (`src/repositories/repo.js`, `src/routes/admin.js`) | `audit_logs` is strictly `INSERT`-only. Logins, config diffs (including `allowedPorts` and per-rule `ruleChanges`), pipeline runs, exports, and `DENIED` responses are recorded with UTC timestamp, actor, role, IP, and outcome. | `tests/security_t_final.test.js` (`Test 6`, `Test 7`) |
| **TM-07** | Information Disclosure | Exported JSON, error payloads, or audit entries leak credentials, session cookies, or Node.js stack traces. | `TB-2 & TB-4` (`src/contracts/schemas.js`, `src/middleware/security.js`) | `redactSensitiveData()` scrubs credential and token keys before logging or exporting. `errorHandler` maps errors to `{ ok: false, error: { code, message, details } }` with zero stack traces. | `tests/security_t_final.test.js` (`Test 4`, `Test 6`) |
| **TM-08** | Denial of Service (Oversized Payloads) | Client sends huge JSON bodies or targets a multi-megabyte HTML page to exhaust memory. | `TB-1 -> TB-2`, `TB-3 -> TB-4` (`src/app.js`, `src/engine/crawler.js`) | Express enforces `100kb` JSON limit (`413 ERR_PAYLOAD_TOO_LARGE`). Crawler enforces `maxCrawlSizeBytes` (`524288` bytes), `redirect: 'manual'`, and a `5000 ms` `AbortController` timeout. | `tests/security_t_final.test.js` (`Test 5`) |
| **TM-09** | Denial of Service (Request Flooding) | Client floods `/api/auth/login`, `/api/engine/*`, or `/api/engine/csp-report`. | `TB-1 -> TB-2` (`src/middleware/security.js`, `src/routes/*`) | `createRateLimiter` enforces per-IP sliding-window quotas (`15/min` login, `60/min` engine, `120/min` CSP reports), returning `429 ERR_RATE_LIMITED` and logging `DENIED`. | `tests/security_t_final.test.js` (`Test 8`) |
| **TM-10** | Tampering (SQL Injection & Crash Loss) | Crafted query filters (`?search=' OR 1=1--`) attempt SQL injection, or server crash drops persisted runs. | `TB-2 -> TB-4` (`src/repositories/repo.js`, `src/db/database.js`) | All queries use parameterized `node:sqlite` prepared statements (`db.prepare(...).get/all/run`). WAL mode preserves workflow runs and audit rows across restarts. | `tests/security_t_final.test.js` (`Test 7`) |
