# 15-Minute Live Demonstration Script

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Duration:** 12–15 Minutes  
**Presenters:** Tayyab Khalid, Abdul Nafay Khan Burki, Muhammad Ibrahim Alam, Fasih Ur Rehman

---

## Pre-Demo Setup

1. Run `npm start` in the repository root and open `http://localhost:3000`.
2. Keep a second terminal ready for `npm test` and `npm run eval`.

---

## Part 1: Manual Login & Baseline Control (0:00 – 3:00)

1. Show that the login screen (`01_login_screen.png`) displays no hardcoded credentials or auto-fill buttons.
2. Sign in manually as `operator` (`Operator@CSP2026!`).
3. Select `/fixtures/normal-safe` and click **Run Full 6-Stage Pipeline**.
   - Highlight Before Score `100/100` (`A`, `PASS`), `0` critical warnings, and `10/10` passed rules (`0%` false positives).

## Part 2: 6-Stage Pipeline & Adverse Fixtures `T1`–`T6` (3:00 – 8:00)

1. Run `/fixtures/t1-xss`:
   - **Stage 1 (`FR-1`):** Shows extracted `eval()`, `document.write()`, `innerHTML`, `location.hash`, and inline `onerror`.
   - **Stage 2 (`FR-2`):** Shows `HDR-CSP-PRESENT` (`CRITICAL`) and companion header failures.
   - **Stage 3 (`FR-3`):** Synthesizes least-privilege `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` and companion headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
   - **Stage 4 (`FR-4`):** Displays simulated blocks, then launch the **Live Browser CSP Sandbox** (`/fixtures/sandbox-frame`) to send a real browser W3C `csp-report` to `/api/engine/csp-report`.
   - **Stage 5 (`FR-5`):** Shows score rising from `0/100` (`F`, `FAIL`) to `100/100` (`A`, `PASS`).
   - **Stage 6 (`FR-6`):** Download the `.txt` Raw HTTP Header Block and `.json` Sanitized Evidence Report.
2. Run `/fixtures/t2-inline` to show computed `'sha256-...'` script/style hashes while `onclick` is flagged as `script-src-attr`. Toggle a Stage 3 option (e.g., `allowFramingSelf` or `nonce` mode) to show live recalculation across Stages 4–6.
3. Run `https://evil.example.com/attack` (or `http://localhost:6379/redis-probe`) to demonstrate immediate pre-fetch `403 ERR_ALLOWLIST_DENIED` blocking (`T6`).

## Part 3: Viewer RBAC Denial, Admin Change & Comparison (8:00 – 12:00)

*(Matches the specification's Illustrative Working Example)*

1. Sign out and sign in as `viewer` (`Viewer@CSP2026!`).
2. Open **History & Run Comparison** (`200 OK` read access), then attempt to run the pipeline or download an export to trigger `403 ERR_AUTH_FORBIDDEN`.
3. Sign out and sign in as `admin` (`Admin@CSP2026!`).
4. Open **Admin & Audit Console**, raise `passScoreThreshold` to `90` and disable `HDR-REFERRER-POLICY`, confirm in the modal, and re-run `/fixtures/t1-xss`.
5. Compare the pre-change run (`Run A`) and post-change run (`Run B`) side-by-side in **History & Run Comparison**, then inspect **Append-Only Security Audit Log** filtered by `DENIED` and `SUCCESS`.

## Part 4: Automated Evaluation & CLI Verification (12:00 – 15:00)

1. Open **Evaluation & Metrics Suite (T1 – T6)** and click **Run Mandatory Evaluation Suite (T1–T6)** to display `100%` Pass Rate, `100%` Rule Coverage, `0%` FPR, `0%` FNR, and per-case latency.
2. Run `npm run eval` and `npm test` in the terminal to verify all 19 automated tests pass.
