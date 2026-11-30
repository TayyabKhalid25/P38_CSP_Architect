# 15-Minute Demo Script (Word-for-Word Narration & Click Guide)

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Target Length:** 12–15 Minutes  
**Presenters:** Tayyab Khalid, Abdul Nafay Khan Burki, Muhammad Ibrahim Alam, Fasih Ur Rehman

---

## Quick Reference (Keep Visible While Recording)

### Login Credentials (Type Manually)
| Role | Username | Password |
| :--- | :--- | :--- |
| **Operator** | `operator` | `Operator@CSP2026!` |
| **Viewer** | `viewer` | `Viewer@CSP2026!` |
| **Admin** | `admin` | `Admin@CSP2026!` |

### Plain-English Cheat Sheet (In Case Anyone Asks)
- **CSP (Content-Security-Policy):** A browser security header that tells the browser which scripts, styles, images, and frames are allowed to load. Everything else is blocked.
- **XSS (Cross-Site Scripting):** When an attacker injects malicious JavaScript into a web page so it runs in a victim's browser.
- **SHA-256 Hash (`'sha256-...'`):** A cryptographic fingerprint of a specific inline script. Instead of allowing *all* inline scripts (unsafe), the browser only runs the exact script matching that fingerprint.
- **SSRF / Allowlist:** Stopping our crawler from reaching external websites or internal network services. Only `localhost` / `127.0.0.1` on approved ports are allowed.
- **RBAC (Role-Based Access Control):** The server checks who you are (`admin`, `operator`, or `viewer`) before allowing an action.
- **CSRF Token (`X-CSRF-Token`):** A secret token attached to every change request so another website cannot trick your browser into running scans or editing settings.

---

## Before You Hit Record

1. Open a terminal in the project folder and run:
   ```bash
   npm start
   ```
2. Open Chrome or Edge to `http://localhost:3000`. You should see the login screen.
3. Keep a second terminal tab open in the project folder (ready for `npm run eval` and `npm test` at the end).

---

## Part 1: Intro, Login & Safe Baseline (0:00 – 3:00)

### 1.1 Opening & Login Screen (0:00 – 1:15)

**[ON SCREEN]** Stay on the login page (`http://localhost:3000`). Point your mouse briefly at the empty Username and Password fields.

**[SAY THIS]**
> "Hi everyone. Today we're demonstrating **CSP Architect**, our Browser Security Header Workbench for Proposal 38.
>
> Most web apps either ship without browser security headers or use overly loose rules that leave them open to attacks like Cross-Site Scripting, Clickjacking, and MIME sniffing. Writing a strict Content Security Policy by hand is tricky, because if you get it wrong, you either break legitimate scripts on your site or accidentally leave security holes open.
>
> CSP Architect solves that. It takes a local web page, inspects its headers and HTML, builds a least-privilege Content Security Policy automatically, tests what would be blocked, scores the before-and-after security posture, and exports ready-to-deploy configuration files.
>
> First, notice the login screen. There are no pre-filled passwords, hints, or one-click demo buttons here—that's intentional for good authentication hygiene. Behind the scenes, passwords are hashed with bcrypt, sessions are stored as SHA-256 hashes in SQLite, and cookies are set to `HttpOnly` and `SameSite=Strict`."

**[DO THIS]**
1. Type `operator` in **Username** and `Operator@CSP2026!` in **Password**.
2. Click **Sign In to Security Workbench**.

---

### 1.2 Normal Safe Baseline Check (1:15 – 3:00)

**[DO THIS]**
1. In the **Built-in Local Target Fixtures & Adverse Cases** dropdown, select **Baseline: Hardened Normal Safe App (`/fixtures/normal-safe`)**.
2. Click **Run Full 6-Stage Pipeline**.
3. Wait a moment for the 6 green `COMPLETED` pills to light up, then scroll smoothly down to **Stage 2** and **Stage 5**.

**[SAY THIS]**
> "I'm signed in as the **Operator**—you can see the role badge in the top right.
>
> Before testing vulnerable pages, we want to prove the tool doesn't cry wolf on a properly secured page. So I'm running our full 6-stage pipeline on `/fixtures/normal-safe`, which is a local test page that already has strong security headers.
>
> You can see all six stages (FR-1 through FR-6) completed in just a few milliseconds.
>
> Scrolling down to Stage 2, our header analyzer checked 10 security rules, and **all 10 passed** with zero critical or high warnings.
>
> And down in Stage 5, the Before Score is **100 out of 100, Grade A, PASS**. That confirms a **0% false positive rate** on a properly hardened application."

---

## Part 2: Walking Through the 6 Stages on a Vulnerable XSS Page — `T1` (3:00 – 6:30)

**[DO THIS]**
1. Scroll back to the top control bar.
2. In the dropdown, select **T1: Reflected/DOM XSS, eval() & Missing CSP (`/fixtures/t1-xss`)**.
3. Click **Run Full 6-Stage Pipeline**.

**[SAY THIS]**
> "Now let's run the exact same pipeline on an intentionally vulnerable page: **T1**, which has no Content Security Policy and contains classic Cross-Site Scripting flaws. Let's walk through all six stages so you can see what's happening under the hood."

### Stage 1 (`FR-1` Local Crawler)
**[DO THIS]** Scroll to **STAGE 1 • FR-1 (Local Crawler & DOM Resource / Hash Extractor)**. Point at the **Inline Event Handlers & Dynamic Code Sinks** table and the **Allowlist & Crawler Evidence Log**.

**[SAY THIS]**
> "In **Stage 1**, the local crawler first verifies that the target is on our approved localhost allowlist. Then it downloads the HTML and parses the DOM.
>
> Look at what it caught automatically: it found an inline `<script>` tagged as an **UNSAFE SINK**, an inline `onerror` attribute on an `<img>` tag, a call to `eval()`, and three dangerous DOM XSS sinks (`document.write`, `innerHTML`, and `location.hash`), showing the exact code snippets. On the right, you can see the raw HTTP headers, and notice `Content-Security-Policy` is completely missing."

### Stage 2 (`FR-2` Header Analysis)
**[DO THIS]** Scroll to **STAGE 2 • FR-2 (Browser Security Header & Directive Evaluator)**.

**[SAY THIS]**
> "In **Stage 2**, the engine evaluates those response headers against our 10 weighted security rules.
>
> All 10 rules failed here. Every row explains *why* it failed, shows the exact evidence, and gives a concrete fix—for example, `HDR-CSP-PRESENT` is a critical 25-point failure because no CSP header was sent at all."

### Stage 3 (`FR-3` Least-Privilege CSP Builder)
**[DO THIS]** Scroll to **STAGE 3 • FR-3 (Least-Privilege Content-Security-Policy Synthesizer)**.

**[SAY THIS]**
> "In **Stage 3**, CSP Architect builds a least-privilege policy automatically.
>
> Notice on the left it generated `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`—and it intentionally refused to allow `'unsafe-inline'` or `'unsafe-eval'`, and refused to hash that unsafe XSS script. On the right, it also recommends companion headers like `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`, with a table explaining every single decision."

### Stage 4 (`FR-4` Violation Collector + Live Browser Sandbox)
**[DO THIS]**
1. Scroll to **STAGE 4 • FR-4 (Violation-Report Collector & Live Browser CSP Sandbox)**.
2. Point briefly at the simulated violation rows in the table.
3. Click **Launch Live Browser CSP Sandbox**.
4. Wait ~1.5 seconds until the blue status text appears inside the iframe and the **Live Browser Telemetry Reports** counter updates.

**[SAY THIS]**
> "In **Stage 4**, the engine simulates what our new policy will block. You can see it flagged the inline `onerror` handler, the unsafe inline script, and the `eval()` call as blocked violations.
>
> Even better, we can test real browser telemetry. When I click **Launch Live Browser CSP Sandbox**, it loads a sandboxed iframe with a real `Content-Security-Policy-Report-Only` header. My actual browser fires a `SecurityPolicyViolationEvent` and sends a W3C JSON report directly to our backend endpoint `/api/engine/csp-report`, which validates, stores, and displays it right here in the table."

**[DO THIS]** Click **Close Sandbox**.

### Stage 5 (`FR-5` Before/After Score) & Stage 6 (`FR-6` Downloadable Config)
**[DO THIS]**
1. Scroll to **STAGE 5 • FR-5 (Quantitative Before / After Security Posture Score)**.
2. Then scroll to **STAGE 6 • FR-6 (Downloadable Deployment Configuration & Evidence Bundle)**.
3. Click **Download .txt Headers** and **Download .json Report** (just to show both downloads trigger cleanly).

**[SAY THIS]**
> "In **Stage 5**, we get a clear quantitative comparison. The page started at **0 out of 100, Grade F, FAIL**, and after applying our synthesized policy and companion headers, it jumps to **100 out of 100, Grade A, PASS**—a 100-point improvement, with a rule-by-rule breakdown below.
>
> Finally, in **Stage 6**, the operator can copy or download two artifacts: a ready-to-deploy **Raw HTTP Response Header Block** as a `.txt` file, and a **Sanitized JSON Evidence Report** as a `.json` file, which is automatically scrubbed so no cookies, passwords, or tokens ever leak into exports."

---

## Part 3: Inline Hashing (`T2`) & SSRF Allowlist Protection (`T6`) (6:30 – 9:00)

### 3.1 Inline Scripts & Interactive Policy Tuning — `T2` (6:30 – 8:00)

**[DO THIS]**
1. Scroll back to the top control bar.
2. Select **T2: Inline Scripts, Styles & Event Handlers (`/fixtures/t2-inline`)** and click **Run Full 6-Stage Pipeline**.
3. Scroll down to **STAGE 3 • FR-3**.
4. Point at the `'sha256-...'` tokens inside the synthesized CSP box.
5. Check the checkbox **Allow Same-Origin Framing (`frame-ancestors 'self'` instead of `'none'`)** — watch Stages 3–6 recalculate automatically! (Or change **CSP Synthesis Mode** to `nonce` and back.)

**[SAY THIS]**
> "Now let's test **T2**, which has a *legitimate* inline configuration script, an inline `<style>` block, and one unsafe inline `onclick` button.
>
> Look at **Stage 3**: instead of weakening the policy with `'unsafe-inline'`, CSP Architect computed exact **SHA-256 cryptographic hashes** for the safe inline script and style and placed them in `script-src` and `style-src`. Meanwhile, the `onclick` attribute is still blocked and flagged for refactoring.
>
> Operators can also tune policies interactively. If I toggle **Allow Same-Origin Framing**, the builder immediately updates `frame-ancestors` to `'self'`, updates `X-Frame-Options` to `SAMEORIGIN`, and recalculates Stages 4, 5, and 6 live."

### 3.2 Allowlist & SSRF Protection — `T6` (8:00 – 9:00)

**[DO THIS]**
1. Scroll back to the top control bar.
2. In the dropdown, select **T6 Adverse: External Host SSRF Test (`https://evil.example.com/attack`)**.
3. Click **Run Full 6-Stage Pipeline**.
4. Point at the red alert banner (`ERR_ALLOWLIST_DENIED`) and the red `REJECTED` status on Stage 1.

**[SAY THIS]**
> "Next is **T6**, which tests our SSRF and allowlist boundary. Because this is a defensive local workbench, it must never scan arbitrary external sites or internal ports.
>
> When I submit `https://evil.example.com/attack`, the server rejects it immediately with **403 `ERR_ALLOWLIST_DENIED`** *before* opening any network connection. It also checks approved TCP ports, so trying to probe an unlisted local port like `localhost:6379` is blocked the same way, and the denied attempt is permanently logged."

---

## Part 4: Viewer RBAC Denial, Admin Policy Change & Audit Trail (9:00 – 12:45)

*(This demonstrates the exact Illustrative Working Example from the project specification.)*

### 4.1 Restricted Viewer Role — Server-Side RBAC (9:00 – 10:15)

**[DO THIS]**
1. Click **Sign Out** in the top right.
2. Sign in with Username `viewer` and Password `Viewer@CSP2026!`.
3. Click tab **03 History & Run Comparison** to show that `viewer` *can* see past runs.
4. Click back to tab **01 6-Stage Security Workbench**, and click **Run Full 6-Stage Pipeline**.
5. Point at the red banner: **`ERR_AUTH_FORBIDDEN` — Access denied: insufficient privileges for this operation.**

**[SAY THIS]**
> "Now let's verify server-side Role-Based Access Control. I'm signing out and logging in as our restricted **Viewer** account.
>
> In Tab 3, the Viewer is allowed to read saved run history and compare past results.
>
> However, if the Viewer tries to run a scan, download an export, or access admin settings, the server enforces least privilege and returns a generic **403 `ERR_AUTH_FORBIDDEN`** denial without exposing any protected action, and logs the attempt in the audit trail."

### 4.2 Admin Policy Update, Confirmation Modal & Side-by-Side Comparison (10:15 – 12:00)

**[DO THIS]**
1. Click **Sign Out** and sign in as `admin` / `Admin@CSP2026!`.
2. Click tab **04 Admin & Audit Console**.
3. Show the **Approved Target Host Allowlist**, **Approved Target TCP Ports**, **Pass Score Threshold**, and the 10-rule table.
4. Change **Pass Score Threshold** from `75` to `90`, and uncheck `HDR-REFERRER-POLICY` in the rules table.
5. Click **Save Configuration Changes**.
6. Pause briefly on the **Confirm System Policy Update** modal so the viewer can see the JSON diff summary, then click **Confirm & Apply Changes**.
7. Switch to tab **01 6-Stage Security Workbench**, select `/fixtures/t1-xss`, and click **Run Full 6-Stage Pipeline**.
8. Switch to tab **03 History & Run Comparison**. Select the earlier `/fixtures/t1-xss` run as **Run A** and the new `/fixtures/t1-xss` run as **Run B**, then click **Compare Selected Runs**. Scroll down slightly to show the comparison cards and rule diff table.

**[SAY THIS]**
> "Now I'll sign in as **Administrator** and open the **Admin & Audit Console**.
>
> Here an admin can configure allowed hosts, allowed TCP ports, pass and critical warning thresholds, and enable, disable, or re-weight any of the 10 security rules.
>
> Let's raise the **Pass Score Threshold** from 75 to 90 and disable the low-severity `HDR-REFERRER-POLICY` rule. Because policy changes are high-impact actions, clicking **Save Configuration Changes** pops up a confirmation dialog summarizing the exact changes—and the same confirmation protects **Reset to Defaults**.
>
> Now I'll re-run `/fixtures/t1-xss` under the updated policy, then open **History & Run Comparison** and compare the pre-change run against the post-change run side-by-side.
>
> Right here you can see the **Pass Thresholds changed from 75 to 90**, and in the rule diff table below, the system traces the exact rule change between Run A and Run B."

### 4.3 Append-Only Audit Log (12:00 – 12:45)

**[DO THIS]**
1. Click tab **04 Admin & Audit Console** and scroll down to **Append-Only Security Audit Log**.
2. Point at the `SUCCESS` and `DENIED` badges (you can filter by `DENIED` in **Filter by Outcome**, then switch back to `All Outcomes`).

**[SAY THIS]**
> "Finally, scrolling down to the **Append-Only Security Audit Log**, every single action we just took is recorded chronologically: logins, logouts, pipeline runs, the `ADMIN_CONFIG_UPDATE` with its before-and-after rule diff, the Viewer's `RBAC_ACCESS_DENIED`, and the Operator's blocked `evil.example.com` SSRF attempt.
>
> In the database layer, this table is strictly insert-only with no update or delete endpoints, and all sensitive tokens or passwords are automatically redacted."

---

## Part 5: Automated Evaluation Suite & Terminal Proof (12:45 – 15:00)

### 5.1 In-Browser Evaluation Suite (12:45 – 13:45)

**[DO THIS]**
1. Click tab **02 Evaluation & Metrics Suite (T1 – T6)**.
2. Click **Run Mandatory Evaluation Suite (T1–T6)**.
3. Point at the 5 KPI cards at the top and the 7 green `PASS` rows below (`BASELINE` + `T1` through `T6`).

**[SAY THIS]**
> "Moving to Tab 2, we built a one-click **Mandatory Evaluation Suite** that tests the safe baseline plus all six required threat scenarios—T1 XSS, T2 inline hashing, T3 third-party wildcards, T4 clickjacking, T5 MIME sniffing, and T6 allowlist SSRF blocking.
>
> Across the entire suite, you can see **100% pass rate (7/7)**, **100% rule coverage**, **0% false positive rate**, **0% false negative rate**, and an average decision latency of around **20 milliseconds**."

### 5.2 Terminal Verification & Wrap-Up (13:45 – 15:00)

**[DO THIS]**
1. Switch to your second terminal window.
2. Run:
   ```bash
   npm run eval
   ```
3. Then run:
   ```bash
   npm test
   ```

**[SAY THIS]**
> "To wrap up, everything is also reproducible from the command line.
>
> `npm run eval` runs the standalone benchmark and prints the full metrics table—100% rule coverage and 0% false positives and negatives.
>
> And `npm test` runs all **19 automated tests** across both `T1–T6` and `T-final`, verifying unauthenticated 401 denials, RBAC 403 enforcement, CSRF protection, malformed and oversized 100 KB payload rejection, rate limiting, SQLite persistence across restarts, and our workbench's own self-protecting CSP and `SameSite=Strict` cookies. All 19 pass with zero failures.
>
> Thank you—we're happy to take any questions."

---

## Quick Q&A Backup (If the Instructor Asks)

- **"Why didn't you hash the script in T1?"** -> *Because Stage 1 detected dangerous XSS sinks (`document.write`, `innerHTML`, `eval`) inside it, so Stage 3 intentionally refuses to allowlist unsafe inline code.*
- **"What stops someone from forging a request without using your UI?"** -> *Every state-changing route checks the `HttpOnly SameSite=Strict` session cookie, server-side role, and the per-session `X-CSRF-Token` header, plus rate limiting and a 100 KB payload limit.*
- **"What happens if the server restarts?"** -> *All runs, violation reports, config settings, and append-only audit logs are stored in SQLite (`data/csp_architect.sqlite`) in WAL mode, and Test 7 in `npm test` verifies recovery across re-initialization.*
- **"Does the workbench protect itself from XSS?"** -> *Yes, `src/app.js` sends its own enforcing `Content-Security-Policy` header (`script-src 'self'; object-src 'none'`), and the UI escapes all crawled HTML snippets before rendering.*
- **"What if an admin locks out the allowlist or breaks the rules?"** -> *Admin can click **Reset to Defaults** in the Admin Console (with confirmation) to restore factory settings immediately.*
