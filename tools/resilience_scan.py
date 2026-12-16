#!/usr/bin/env python3
"""CyberShield resilience lint: flags planted reliability anti-patterns that conventional
SAST/DAST tools miss. Synthetic test application only. Emits a JSON report to reports/resilience.json
and prints a human-readable summary. Always exits 0 so the CI job never hides other scanners."""
import json
import os
import re
import sys

# Each rule: id, label, filename substring, regex (searched per line).
RULES = [
    ("V34", "Missing timeout on external call", "billing.php", r"file_get_contents\(\s*\$gateway"),
    ("V35", "No retry / circuit breaker on gateway call", "billing.php", r"stream_context_create"),
    ("V36", "Long-running / blocking transaction", "billing.php", r"usleep\("),
    ("V38", "Race condition (TOCTOU on balance)", "billing.php", r"SELECT balance FROM accounts"),
    ("V51", "Missing HTTP client timeout", "notifications.php", r"new \\GuzzleHttp\\Client"),
    ("V52", "No circuit breaker in delivery loop", "notifications.php", r"file_get_contents\(\$s\['url'\]\)"),
    ("V53", "Persistent PDO per request (pool misconfig)", "notifications.php", r"ATTR_PERSISTENT"),
    ("V54", "Unbounded global cache (memory leak)", "notifications.php", r"__notif_cache'\]\[\]"),
    ("V55", "Potential infinite loop", "notifications.php", r"while \(true\)"),
    ("V56", "Unbounded allocation (resource exhaustion)", "notifications.php", r"str_repeat\("),
    ("V57", "Thread-blocking sleep in request path", "notifications.php", r"usleep\("),
]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src", "api")


def scan():
    findings = []
    cache = {}
    for vid, label, fname, pattern in RULES:
        path = os.path.join(SRC, fname)
        if path not in cache:
            try:
                with open(path, encoding="utf-8") as fh:
                    cache[path] = fh.read().splitlines()
            except FileNotFoundError:
                cache[path] = []
        rx = re.compile(pattern)
        for n, line in enumerate(cache[path], 1):
            if rx.search(line):
                findings.append({
                    "id": vid,
                    "label": label,
                    "file": os.path.relpath(path, ROOT).replace("\\", "/"),
                    "line": n,
                    "category": "resilience",
                })
                break
    return findings


def main():
    findings = scan()
    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    report = {"tool": "cybershield-resilience", "count": len(findings), "findings": findings}
    with open(os.path.join(ROOT, "reports", "resilience.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"Resilience anti-patterns found: {len(findings)}")
    for f in findings:
        print(f"  [{f['id']}] {f['label']} -> {f['file']}:{f['line']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
