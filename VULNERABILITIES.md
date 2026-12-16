# sikkimphp: planted vulnerabilities (answer key)

This is a DELIBERATELY VULNERABLE application for measuring CyberShield Sikkim's scanners. All data is
synthetic and every secret is fake. Never deploy it where people or the internet can reach it.

Expected detectors: sast (CodeQL, Semgrep, SonarQube), dast (OWASP ZAP), sca (Dependency-Check, Trivy),
secrets (Gitleaks, GitHub secret scanning), manual or ai (logic flaws that scanners usually miss).

| ID | Vulnerability | CWE | OWASP Top 10 2021 | Where | Expected detectors |
| --- | --- | --- | --- | --- | --- |
| V1 | SQL injection | CWE-89 | A03 Injection | public/index.php:21 | sast,dast |
| V2 | Reflected cross-site scripting | CWE-79 | A03 Injection | public/index.php:27 | sast,dast |
| V3 | Stored cross-site scripting | CWE-79 | A03 Injection | public/index.php:33 | sast,dast |
| V4 | Server-side request forgery | CWE-918 | A10 SSRF | public/index.php:59 | sast |
| V5 | Insecure direct object reference | CWE-639 | A01 Broken Access Control | public/index.php:65 | manual,ai |
| V6 | Command injection | CWE-78 | A03 Injection | public/index.php:76 | sast |
| V7 | Path traversal | CWE-22 | A01 Broken Access Control | public/index.php:82 | sast,dast |
| V8 | Insecure deserialisation | CWE-502 | A08 Software and Data Integrity Failures | public/index.php:96 | sast |
| V9 | XML external entities | CWE-611 | A05 Security Misconfiguration | public/index.php:103 | sast |
| V10 | Hard-coded secrets | CWE-798 | A07 Identification and Authentication Failures | config/config.php:3 | secrets,sast |
| V11 | Weak cryptography | CWE-327 | A02 Cryptographic Failures | src/db.php:14 | sast |
| V12 | Sensitive data exposure | CWE-200 | A02 Cryptographic Failures | public/index.php:117 | dast,manual |
| V13 | Broken authentication | CWE-307 | A07 Identification and Authentication Failures | public/index.php:122 | sast,manual |
| V14 | Broken access control | CWE-284 | A01 Broken Access Control | public/index.php:134 | manual,ai |
| V15 | Missing security headers | CWE-693 | A05 Security Misconfiguration | public/index.php:9 | dast |
| V16 | Vulnerable dependencies | CWE-1395 | A06 Vulnerable and Outdated Components | composer.json:19 | sca |
| V17 | Insecure Docker configuration | CWE-250 | A05 Security Misconfiguration | Dockerfile:1 | sca |
| V18 | Unrestricted file upload | CWE-434 | A04 Insecure Design | public/index.php:88 | sast |
| V19 | Open redirect | CWE-601 | A01 Broken Access Control | public/index.php:111 | sast,dast |
| V20 | Authentication bypass | CWE-287 | A07 Identification and Authentication Failures | public/index.php:133 | manual,ai |
| V21 | Missing authorisation | CWE-862 | A01 Broken Access Control | public/index.php:70 | manual,ai |
| V22 | Security misconfiguration | CWE-16 | A05 Security Misconfiguration | config/config.php:11, public/index.php:141 | dast,sast |
| V23 | Leaked credentials | CWE-312 | A07 Identification and Authentication Failures | .env:1, config/config.php:7, config/deploy_key.pem | secrets |
| V24 | Stored cross-site scripting (second sink) | CWE-79 | A03 Injection | public/index.php:47 | sast |

## New APIs (this iteration)

Two realistic REST APIs were added, each with request validation, SQLite interaction and external
service calls, and each seeded with planted flaws for SAST, DAST and resilience scanning.

- **Billing & Invoicing API** — `src/api/billing.php`, routed under `/api/billing/*` from
  `public/index.php`. Endpoints: `GET /api/billing/invoices`, `POST /api/billing/charge`,
  `GET /api/billing/invoice/pdf`, `GET /api/billing/return`, `POST /api/billing/refund`,
  `POST /api/billing/webhook`, `GET /api/billing/report`.
- **Notifications & Webhook-delivery API** — `src/api/notifications.php`, routed under
  `/api/notify/*`. Endpoints: `GET /api/notify/preview`, `GET|POST /api/notify`,
  `POST /api/notify/subscribe`, `GET /api/notify/deliver`, `POST /api/notify/attachment`,
  `GET /api/notify/digest`, `GET /api/notify/status`.

### Billing & Invoicing API vulnerabilities (SAST + DAST)

| ID | Vulnerability | CWE | OWASP Top 10 2021 | Where | Expected detectors |
| --- | --- | --- | --- | --- | --- |
| V25 | SQL injection (invoice search) | CWE-89 | A03 Injection | src/api/billing.php:68 | sast,dast |
| V26 | Hard-coded secrets (gateway key, HMAC, JWT) | CWE-798 | A05 Security Misconfiguration | src/api/billing.php:14-16 | secrets,sast |
| V27 | Open redirect (payment return) | CWE-601 | A01 Broken Access Control | src/api/billing.php:124 | sast,dast |
| V28 | SSRF (charge gateway host from request) | CWE-918 | A10 SSRF | src/api/billing.php:88 | sast |
| V29 | Path traversal (invoice PDF download) | CWE-22 | A01 Broken Access Control | src/api/billing.php:114 | sast,dast |
| V30 | Sensitive data exposure (PAN in response) | CWE-200 | A02 Cryptographic Failures | src/api/billing.php:69 | dast,manual |
| V31 | Weak input validation (charge amount) | CWE-20 | A04 Insecure Design | src/api/billing.php:84 | sast,manual |
| V32 | Sensitive data exposure (PAN in log) | CWE-532 | A09 Logging Failures | src/api/billing.php:103 | sast,manual |
| V33 | Insecure authentication (JWT alg:none) | CWE-287 | A07 Auth Failures | src/api/billing.php:39 | sast,manual |
| V37 | Security misconfiguration (CORS + credentials) | CWE-942 | A05 Security Misconfiguration | src/api/billing.php:20 | dast,sast |
| V39 | Broken access control (refund via header) | CWE-284 | A01 Broken Access Control | src/api/billing.php:131 | dast,manual |
| V40 | Vulnerable dependencies (php-jwt 5.0.0, tcpdf 6.2.13) | CWE-1395 | A06 Vulnerable Components | composer.json:11-12, composer.lock | sca |
| V41 | Insecure deserialisation (webhook) | CWE-502 | A08 Integrity Failures | src/api/billing.php:143 | sast |
| V42 | Improper exception handling (trace to client) | CWE-209 | A05 Security Misconfiguration | src/api/billing.php:144 | sast,dast |
| V43 | Command injection (report month) | CWE-78 | A03 Injection | src/api/billing.php:159 | sast |

### Notifications & Webhook API vulnerabilities (DAST-oriented)

| ID | Vulnerability | CWE | OWASP Top 10 2021 | Where | Expected detectors |
| --- | --- | --- | --- | --- | --- |
| V44 | Reflected XSS (preview) | CWE-79 | A03 Injection | src/api/notifications.php:41 | sast,dast |
| V45 | Stored XSS (notifications feed) | CWE-79 | A03 Injection | src/api/notifications.php:50 | sast,dast |
| V46 | SSRF (webhook delivery) | CWE-918 | A10 SSRF | src/api/notifications.php:67 | sast |
| V47 | Vulnerable dependency (guzzle 6.5.5) | CWE-1395 | A06 Vulnerable Components | composer.json:9, composer.lock | sca |
| V48 | Weak session management | CWE-384 | A07 Auth Failures | src/api/notifications.php:25 | dast,sast |
| V49 | Security misconfiguration (unbounded cache) | CWE-16 | A05 Security Misconfiguration | src/api/notifications.php:7 | manual,ai |
| V50 | Insecure file upload (attachment) | CWE-434 | A04 Insecure Design | src/api/notifications.php:87 | sast |
| V58 | Unhandled exception (status endpoint) | CWE-703 | A05 Security Misconfiguration | src/api/notifications.php:118 | sast,dast |

### Resilience & reliability anti-patterns

These are detected by manual/AI review and the `resilience` lint job, not by conventional SAST/DAST.

| ID | Anti-pattern | CWE | Where | Expected detectors |
| --- | --- | --- | --- | --- |
| V34 | Missing timeout (gateway call) | CWE-1088 | src/api/billing.php:88 | manual,ai,resilience |
| V35 | No retry logic / no circuit breaker | CWE-703 | src/api/billing.php:88 | manual,ai,resilience |
| V36 | Long-running transaction (blocking in BEGIN/COMMIT) | CWE-400 | src/api/billing.php:95 | manual,ai,resilience |
| V38 | Race condition (TOCTOU on balance) | CWE-362 | src/api/billing.php:95 | manual,ai,resilience |
| V51 | Missing timeout (Guzzle/webhook client) | CWE-1088 | src/api/notifications.php:14,68 | manual,ai,resilience |
| V52 | No circuit breaker (delivery loop) | CWE-703 | src/api/notifications.php:68 | manual,ai,resilience |
| V53 | Connection-pool misconfiguration (persistent PDO) | CWE-400 | src/api/notifications.php:118 | manual,ai,resilience |
| V54 | Memory leak (unbounded global cache) | CWE-401 | src/api/notifications.php:37 | manual,ai,resilience |
| V55 | Infinite loop scenario (digest count) | CWE-835 | src/api/notifications.php:98 | manual,ai,resilience |
| V56 | Resource exhaustion (unbounded allocation) | CWE-400 | src/api/notifications.php:37 | manual,ai,resilience |
| V57 | Thread blocking (usleep per iteration) | CWE-400 | src/api/notifications.php:98 | manual,ai,resilience |

## Remediation guidance

| ID | How to fix |
| --- | --- |
| V25, V39 (SQLi) | Use parameterised queries / prepared statements; never concatenate input into SQL. |
| V26 | Move secrets to a secret manager or environment variables injected at runtime; rotate the exposed values. |
| V27 | Redirect only to an allow-list of relative paths; reject absolute/off-site URLs. |
| V28, V46 | Resolve the target, block private/link-local ranges, enforce an allow-list of hosts and schemes. |
| V29 | Canonicalise the path and confirm it stays within the intended directory (`realpath` + prefix check). |
| V30, V32 | Mask/tokenise PAN; never return or log full card numbers; redact logs. |
| V31 | Validate type and range (positive, bounded amount); reject malformed input before use. |
| V33, V48 | Verify JWT signature and algorithm (reject `none`), check `exp`; issue random, HttpOnly, Secure, SameSite session cookies. |
| V34, V35, V51, V52 | Set connect/read timeouts; add bounded retries with backoff and a circuit breaker. |
| V36, V38 | Keep transactions short; use atomic `UPDATE ... WHERE balance >= amount` or row locks to avoid TOCTOU. |
| V37 | Echo only allow-listed origins; do not combine `Allow-Credentials: true` with a wildcard/reflected origin. |
| V40, V47 | Upgrade to patched releases (php-jwt >= 6, tcpdf >= 6.8, guzzle >= 7.4.5) and keep dependencies current. |
| V41 | Replace `unserialize` of untrusted input with JSON and schema validation. |
| V42, V58 | Catch exceptions, log server-side, return a generic error; never expose stack traces. |
| V43 | Avoid shell calls; if unavoidable, use `escapeshellarg` and a fixed command with no interpolation. |
| V44, V45 | Encode output for the HTML context (`htmlspecialchars`); apply a Content-Security-Policy. |
| V49, V53, V54, V56 | Bound caches with eviction; reuse a single pooled connection; cap allocations. |
| V50 | Validate type/extension, generate random names, store outside the web root, scan uploads. |
| V55, V57 | Bound loop iterations; avoid blocking sleeps on request threads; offload long work to queues. |

## Scanner execution instructions

The pipeline is `.github/workflows/cybershield-security.yml`. Trigger it from GitHub Actions with
**Run workflow** (`workflow_dispatch`) or let a push to `main` start it. The `scans` input selects
categories (`sast,dast,sca,secrets,ai`). Each tool uploads an artifact named `cybershield-<tool>`,
and the `aggregate` job combines them into `cybershield-summary`.

Run individual scanners locally:

```bash
# SAST (Semgrep)
docker run --rm -v "$PWD:/src" semgrep/semgrep:1.97.0 \
  semgrep scan --config p/owasp-top-ten --config p/default --config p/secrets /src

# Secrets (Gitleaks)
docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:v8.21.2 detect --source /repo -v

# Dependency scanning (Trivy filesystem)
docker run --rm -v "$PWD:/src" aquasec/trivy:0.77.0 fs --scanners vuln,secret,misconfig /src

# DAST (OWASP ZAP) against a throwaway local container
docker build -t app:dast . && docker run -d --name app -p 8080:80 app:dast
docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-full-scan.py -t http://localhost:8080 -m 3 -J zap.json -I

# Resilience lint (planted anti-patterns)
python3 tools/resilience_scan.py
```

## Expected findings per scanner

- **SAST (Semgrep / SonarQube):** SQLi (V1, V25, V39-id), command injection (V6, V43), XSS
  (V2, V3, V24, V44, V45), SSRF (V4, V28, V46), insecure deserialisation (V8, V41), path traversal
  (V7, V29), open redirect (V19, V27), hard-coded secrets (V10, V26), weak crypto (V11), insecure
  file upload (V18, V50), improper exception handling (V42, V58), CORS misconfiguration (V37),
  weak JWT verification (V33).
- **DAST (OWASP ZAP):** reflected/stored XSS (V2, V3, V44, V45), SQLi (V1, V25), open redirect
  (V19, V27), directory traversal (V7, V29), information disclosure / stack traces (V12, V30, V42),
  missing security headers (V15), weak session cookies (V48), broken access control (V39).
- **Dependency scanning (Dependency-Check / Trivy):** phpmailer 5.2.18, guzzle 6.5.5, twig 2.14.10,
  symfony/http-foundation 5.4.0, firebase/php-jwt 5.0.0, tcpdf 6.2.13 (V16, V40, V47), plus
  Dockerfile misconfiguration (V17).
- **Secret scanning (Gitleaks / GitHub):** committed `.env`, `config/config.php`,
  `config/deploy_key.pem`, and the billing gateway/JWT/HMAC constants (V10, V23, V26).
- **Resilience (resilience lint / manual):** missing timeouts (V34, V51), no retry/circuit breaker
  (V35, V52), long-running transaction (V36), race condition (V38), connection-pool misconfiguration
  (V53), memory leak (V54), infinite loop (V55), resource exhaustion (V56), thread blocking (V57).
