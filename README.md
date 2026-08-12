# Web Application Vulnerability Scanner

A Python CLI tool that scans a target web application for a subset of the
OWASP Top 10 — SQL Injection, Reflected XSS, and missing security
headers — and generates a professional HTML report with severity
ratings and remediation guidance.

⚠️ **Only scan applications you own or have explicit written permission
to test.** This tool is built and tested against intentionally
vulnerable applications (DVWA) for educational and portfolio purposes.
Scanning systems without authorization is illegal.

## Why This Project

Automated scanners like Burp Suite and OWASP ZAP work by injecting
known-bad input and watching how the application responds. Building a
simplified version from scratch forces an understanding of *why* each
vulnerability class is detectable in the first place — not just how to
run someone else's tool. Each module here documents the specific
signal it looks for and why that signal indicates a real issue.

## Features

- **SQL Injection detection** — submits payloads into discovered form
  fields (or a named GET parameter) and checks responses for known
  database error signatures (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)
- **Reflected XSS detection** — injects a unique, per-request marker
  payload and checks whether it comes back unescaped, avoiding false
  positives from generic payloads
- **Security header analysis** — checks for the presence of
  Content-Security-Policy, Strict-Transport-Security, X-Frame-Options,
  X-Content-Type-Options, and Referrer-Policy
- **Form discovery** — automatically parses `<form>` elements on
  server-rendered pages
- **Authenticated scanning (DVWA)** — logs in through DVWA's CSRF-token
  login flow and reuses the resulting session cookie, then can set the
  target's security level before scanning
- **Professional HTML report** — severity-tagged findings
  (Critical/High/Medium/Low) with evidence and remediation advice
- Unit-tested detection and token-parsing logic (no network access
  required to run tests)

## Project Structure

```
web_vuln_scanner/
  scanner.py                 # CLI entry point and orchestration
  modules/
    sql_injection.py         # SQLi payloads + error-signature detection
    xss_detector.py          # Marker-based reflected XSS detection
    header_analyzer.py       # Security header presence checks
    auth.py                  # DVWA login (CSRF token + session cookie)
  payloads/
    sqli_payloads.txt        # Optional external payload file
  reports/
    report_template.html     # Jinja2 HTML report template
  tests/
    test_modules.py          # Unit tests for detection + auth logic
  requirements.txt
  README.md
```

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Anonymous target (no login required)

```bash
python scanner.py --url http://localhost:3000 --report reports/scan_report.html
```

### DVWA (authenticated)

DVWA sits behind a login page, so anonymous requests just hit
`login.php` instead of the vulnerable pages. Use `--dvwa` to log in
first and scan its known vulnerable endpoints directly:

```bash
python scanner.py --url http://localhost --dvwa \
    --dvwa-username admin --dvwa-password password \
    --dvwa-security low \
    --report reports/dvwa_report.html
```

Sample console output:

```
[*] Fetching http://localhost/login.php
[+] Logged into DVWA as 'admin'
[+] DVWA security level set to 'low'
[*] Checking security headers
[*] Testing SQL Injection -> http://localhost/vulnerabilities/sqli/
[*] Testing Reflected XSS -> http://localhost/vulnerabilities/xss_r/

[+] Scan complete. 4 finding(s).
    [Critical] SQL Injection @ http://localhost/vulnerabilities/sqli/
    [High] Reflected Cross-Site Scripting (XSS) @ http://localhost/vulnerabilities/xss_r/
    [Medium] Missing Security Header @ http://localhost
    [Low] Missing Security Header @ http://localhost

[+] Report written to reports/dvwa_report.html
```

Open the report file in a browser to see severity badges and
remediation guidance per finding.

## Testing

```bash
python -m unittest tests.test_modules -v
```

## Design Notes / Scope

- Detection is **signature-based**, not exhaustive. It won't catch
  blind or time-based SQL injection, DOM-based XSS, or stored XSS that
  requires a second request to trigger.
- The XSS check uses a unique per-run marker rather than a generic
  `<script>alert(1)</script>` payload to reduce false positives from
  payloads appearing in error pages without actually being
  unescaped/executed.
- **Static HTML parsing does not discover forms rendered client-side
  by JavaScript frameworks** (e.g. OWASP Juice Shop's Angular
  frontend). A headless browser (Selenium/Playwright) would be
  required to test single-page applications — this was discovered
  while testing against Juice Shop, where the generic form-based scan
  correctly found 0 forms because none exist in the raw HTML.
- The `--dvwa` mode works around form-discovery limits for DVWA
  specifically by targeting its known vulnerable endpoints directly
  by query parameter, after authenticating through its CSRF-protected
  login flow.

## Roadmap / Possible Extensions

- Selenium/Playwright support for JavaScript-rendered SPAs
- CSRF token validation checks
- Directory/file exposure checks (`.git`, `.env`)
- Session cookie flag checks (`HttpOnly`, `Secure`)
- CI integration (run against a target on every push)
