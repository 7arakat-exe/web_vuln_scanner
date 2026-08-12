import argparse
import sys
from datetime import datetime
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup
from jinja2 import Environment, FileSystemLoader

from modules import sql_injection, xss_detector, header_analyzer, auth

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

DVWA_TARGETS = {
    "sqli": {"path": "/vulnerabilities/sqli/", "param": "id"},
    "xss_reflected": {"path": "/vulnerabilities/xss_r/", "param": "name"},
}


def fetch(session, url):
    return session.get(url, timeout=10)


def parse_forms(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form_tag in soup.find_all("form"):
        action = form_tag.get("action") or ""
        method = form_tag.get("method", "get")
        inputs = []
        for input_tag in form_tag.find_all(["input", "textarea", "select"]):
            inputs.append({
                "name": input_tag.get("name"),
                "type": input_tag.get("type", "text"),
            })
        forms.append({
            "action": urljoin(base_url, action) if action else base_url,
            "method": method,
            "inputs": inputs,
        })
    return forms


def run_generic_scan(session, target_url, sqli_payloads):
    """Original flow: fetch a page, parse its forms, test each one."""
    findings = []

    print(f"[*] Fetching {target_url}")
    resp = fetch(session, target_url)

    print("[*] Checking security headers")
    findings.extend(header_analyzer.analyze(resp))

    print("[*] Parsing forms")
    forms = parse_forms(resp.text, target_url)
    print(f"    Found {len(forms)} form(s)")

    for i, form in enumerate(forms, start=1):
        print(f"[*] Testing form {i}/{len(forms)} -> {form['action']} ({form['method'].upper()})")
        findings.extend(sql_injection.test_form(session, form, target_url, sqli_payloads))
        findings.extend(xss_detector.test_form(session, form, target_url))

    return findings


def run_dvwa_scan(session, base_url, sqli_payloads):
    """DVWA-specific flow: test known vulnerable pages directly by
    their query parameter, using the authenticated session."""
    findings = []

    home_resp = fetch(session, base_url)
    print("[*] Checking security headers")
    findings.extend(header_analyzer.analyze(home_resp))

    sqli_url = urljoin(base_url, DVWA_TARGETS["sqli"]["path"])
    print(f"[*] Testing SQL Injection -> {sqli_url}")
    findings.extend(sql_injection.test_get_param(
        session, sqli_url, DVWA_TARGETS["sqli"]["param"], sqli_payloads
    ))

    xss_url = urljoin(base_url, DVWA_TARGETS["xss_reflected"]["path"])
    print(f"[*] Testing Reflected XSS -> {xss_url}")
    findings.extend(xss_detector.test_get_param(
        session, xss_url, DVWA_TARGETS["xss_reflected"]["param"]
    ))

    return findings


def generate_report(target_url, findings, output_path):
    findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

    env = Environment(loader=FileSystemLoader("reports"))
    template = env.get_template("report_template.html")

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    html = template.render(
        target_url=target_url,
        scan_date=datetime.now().strftime("%Y-%m-%d %H:%M"),
        findings=findings,
        counts=counts,
        total=len(findings),
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"[+] Report written to {output_path}")
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Scan a web application for OWASP Top 10 issues (SQLi, XSS, missing headers)."
    )
    parser.add_argument("--url", required=True, help="Target base URL, e.g. http://localhost:3000")
    parser.add_argument("--report", default="reports/scan_report.html", help="Path to write the HTML report")
    parser.add_argument("--sqli-payloads", default=None, help="Optional path to a custom SQLi payload file")
    parser.add_argument("--dvwa", action="store_true", help="Authenticate to DVWA and scan its known vulnerable pages directly")
    parser.add_argument("--dvwa-username", default="admin")
    parser.add_argument("--dvwa-password", default="password")
    parser.add_argument("--dvwa-security", default="low", choices=["low", "medium", "high"])
    args = parser.parse_args()

    sqli_payloads = sql_injection.load_payloads(args.sqli_payloads)

    try:
        if args.dvwa:
            session = auth.dvwa_login(args.url, args.dvwa_username, args.dvwa_password)
            auth.dvwa_set_security_level(session, args.url, args.dvwa_security)
            findings = run_dvwa_scan(session, args.url, sqli_payloads)
        else:
            session = requests.Session()
            findings = run_generic_scan(session, args.url, sqli_payloads)
    except requests.RequestException as exc:
        print(f"[!] Could not reach target: {exc}")
        sys.exit(1)
    except RuntimeError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    print(f"\n[+] Scan complete. {len(findings)} finding(s).")
    for f in findings:
        print(f"    [{f['severity']}] {f['type']} @ {f['url']}")

    generate_report(args.url, findings, args.report)


if __name__ == "__main__":
    main()
