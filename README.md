# sikkimphp: deliberately vulnerable test application

**Warning: this application is insecure on purpose.** It exists to measure CyberShield Sikkim's scanners against a
known answer key ([VULNERABILITIES.md](VULNERABILITIES.md)). All data is synthetic and every secret is fake.
Never deploy it where people or the internet can reach it; run it only in CI or an isolated test network.

- Stack: PHP 8 on Apache, SQLite with synthetic seed data, Composer dependencies pinned to vulnerable versions.
- Run locally: `php -S 127.0.0.1:8081 -t public public/index.php`.
- Security pipeline: `.github/workflows/cybershield-security.yml` (Semgrep, SonarQube when configured, OWASP ZAP
  against a throwaway container on the runner, OWASP Dependency-Check, Trivy, Gitleaks). CodeQL does not analyse
  PHP, so its job records that and skips. CyberShield's Sikimvulnerability page starts the pipeline and collects the reports.
- Optional repository secrets: `SONAR_TOKEN` and `SONAR_HOST_URL` (SonarQube), `NVD_API_KEY` (faster Dependency-Check).
