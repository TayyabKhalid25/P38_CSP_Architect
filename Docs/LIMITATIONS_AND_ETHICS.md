# Technical Limitations & Ethical Scope Statement

**Project:** Proposal 38 — CSP Architect: Browser Security Header Workbench  
**Course / Group:** Class 3, Group 6 | **Domain:** Web Security  
**Lead Author:** Tayyab Khalid

---

## 1. Known Technical Limitations

1. **Static HTML DOM Parsing vs. Runtime JavaScript Mutation (`FR-1`):**
   - `src/engine/crawler.js` fetches the HTTP response and parses HTML statically with `cheerio`. Scripts, styles, or frames injected solely via client-side DOM manipulation after user clicks are not seen during static HTML extraction unless captured through Stage 4's live browser `POST /api/engine/csp-report` endpoint.
2. **Inline Event Handler Refactoring Requirement (`FR-3` & `FR-4`):**
   - CSP Level 2/3 cryptographic hashes (`'sha256-...'`) authorize `<script>` elements directly, whereas inline event attributes (`onclick`, `onerror`, `onload`) would require `'unsafe-inline'` or `'unsafe-hashes'`. CSP Architect refuses to emit `'unsafe-inline'`, flags inline attributes as `script-src-attr` violations, and recommends moving handlers to external `addEventListener()` scripts.
3. **Single-URL Crawl Scope per Run:**
   - Each execution evaluates one explicit `targetUrl` with `redirect: 'manual'`, keeping latency deterministic (`~19 ms` mean) and preventing multi-hop crawl loops or open-redirect SSRF.
4. **Process-Local Rate-Limiting Store:**
   - `createRateLimiter` stores sliding-window timestamps in a process-local `Map`. Multi-instance deployments would need a shared store such as Redis.

---

## 2. Ethical Scope & Defensive Guardrails

CSP Architect is strictly a defensive header analysis workbench for local development and classroom testing:

- **Pre-Fetch Host & Port Allowlist (`T6`):** `validateTargetUrl()` restricts crawling to `localhost` / `127.0.0.1` and approved local TCP ports (`3000`, `4000`, `8080` by default). External domains and cloud metadata IPs (`169.254.169.254`) are blocked with `403 ERR_ALLOWLIST_DENIED` before any socket opens.
- **Zero Offensive Payloads:** The crawler issues passive `GET` requests and never injects exploit strings into target applications.
- **Self-Contained Fixtures (`/fixtures/*`):** All vulnerability demonstrations (`T1`–`T6`) run offline against local Express routes in `src/fixtures/fixturesRouter.js`.
- **Automatic Credential Redaction:** `redactSensitiveData()` scrubs passwords, secrets, tokens, cookies, and authorization headers (`[REDACTED]`) before writing `audit_logs` or exporting JSON reports.
