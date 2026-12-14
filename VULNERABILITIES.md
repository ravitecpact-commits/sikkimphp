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
