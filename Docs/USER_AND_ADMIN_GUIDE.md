# User, Operator & Administrator Guide

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**Lead Author:** Tayyab Khalid

---

## 1. Local Setup & Commands

CSP Architect requires **Node.js >= 22.5.0** (using built-in `node:sqlite` and `node:test`). No external database service or native C++ build toolchain is needed.

```bash
# Install dependencies
npm install

# Start the local workbench server at http://localhost:3000
npm start

# Run automated test suites (19 tests)
npm test

# Run standalone CLI evaluation benchmark
npm run eval
```

---

## 2. Accounts & Server-Side Permissions

For authentication hygiene, the login page contains no pre-filled credentials, password hints, or quick-fill buttons. Sign in manually at `http://localhost:3000`:

| Role | Username | Password | Permitted Operations | Denied Operations (`403 ERR_AUTH_FORBIDDEN`) |
| :--- | :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@CSP2026!` | Full pipeline execution, evaluation suite, history & comparison, `.txt`/`.json` exports, configuration editing, and append-only audit log inspection. | None (every action is logged). |
| **Operator** | `operator` | `Operator@CSP2026!` | Full 6-stage pipeline, individual stage execution, live violation sandbox, `T1`–`T6` evaluation suite, history & comparison, `.txt`/`.json` exports, read-only config lookup. | Modifying `system_config` (`PUT/POST /api/admin/config`) and viewing `/api/audit/logs`. |
| **Viewer** | `viewer` | `Viewer@CSP2026!` | Read-only access to workflow run history (`GET /api/reports/runs`) and side-by-side comparison (`GET /api/reports/compare`). | Running crawls/pipelines, downloading `.txt`/`.json` exports, modifying config, or reading audit logs. |

![Manual Sign-In View](images/screenshots/01_login_screen.png)

---

## 3. Operator Workflow (`FR-1` to `FR-6`)

1. **Select a Target URL:** Pick a built-in fixture (`/fixtures/normal-safe`, `/fixtures/t1-xss` through `/fixtures/t6-allowlist`, or the adverse SSRF target `https://evil.example.com/attack`) or enter a custom URL on an allowlisted host and TCP port.
2. **Run Full Pipeline or Step-by-Step:**
   - Click **Run Full 6-Stage Pipeline** (`POST /api/engine/run-pipeline`) to execute `FR-1` through `FR-6`, persist the run in SQLite, and populate all six panels.
   - Or run individual stages and tune Stage 3 options (`strict-hash`, `strict-origin`, `nonce`, `allowInlineHashes`, `allowFramingSelf`, `includeReportUri`, `allowedThirdPartyOrigins`) to recalculate Stages 4–6 immediately.
3. **Collect Live Browser CSP Reports (Stage 4):** Click **Launch Live Browser CSP Sandbox** to embed `/fixtures/sandbox-frame`, which sets `Content-Security-Policy-Report-Only` and submits real browser reports to `POST /api/engine/csp-report`.
4. **Export Deployment Artifacts (Stage 6 & History):** Download the **Raw HTTP Response Header Block (`.txt`)** or the **Sanitized JSON Evidence Report (`.json`)**.

![Live Browser CSP Sandbox in Stage 4](images/screenshots/05_stage4_violations_live_sandbox.png)

---

## 4. Administrator Workflow & Recovery Procedures

1. **System Configuration (`Admin & Audit Console`):**
   - Edit `Approved Target Host Allowlist` (default `localhost, 127.0.0.1`), `Approved Target TCP Ports` (default `3000, 4000, 8080`), `Pass Score Threshold` (default `75`), `Critical Warning Threshold` (default `50`), and individual rule toggles/weights.
   - Both **Save Configuration Changes** and **Reset to Defaults** require confirmation via the modal dialog and record before/after diffs (including `allowedPorts` and per-rule `ruleChanges`) in `audit_logs`.
2. **Run Comparison:** Open **History & Run Comparison**, choose pre-change `Run A` and post-change `Run B`, and click **Compare Selected Runs** to inspect score deltas, directive diffs, and rule verdict changes.
3. **Audit Log Filtering:** Filter `audit_logs` by outcome (`SUCCESS`, `DENIED`, `FAILURE`), action code, or actor username.
4. **Recovery Instructions:**
   - **Misconfigured Allowlist or Rule Weights:** Sign in as `admin`, open **Admin & Audit Console**, and click **Reset to Defaults** (confirmed via modal) or invoke `POST /api/admin/config/reset`.
   - **Locked-Out Client (`429 ERR_RATE_LIMITED`):** Wait 60 seconds for the sliding window to expire.
   - **Server Restart:** SQLite WAL persistence preserves `workflow_runs`, `violation_reports`, `system_config`, and `audit_logs` in `data/csp_architect.sqlite` across restarts. To rebuild a clean local database, stop the server and remove `data/csp_architect.sqlite*`; `initDb()` recreates the schema and default accounts on startup.

![Admin Configuration Confirmation Modal](images/screenshots/11_admin_config_confirm_modal.png)
