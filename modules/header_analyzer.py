

EXPECTED_HEADERS = [
    {
        "header": "Content-Security-Policy",
        "severity": "Medium",
        "remediation": "Define a Content-Security-Policy to restrict which sources scripts, styles, and frames can load from.",
    },
    {
        "header": "Strict-Transport-Security",
        "severity": "Medium",
        "remediation": "Add Strict-Transport-Security (HSTS) to force browsers to use HTTPS for all future requests.",
    },
    {
        "header": "X-Frame-Options",
        "severity": "Low",
        "remediation": "Set X-Frame-Options to DENY or SAMEORIGIN to prevent clickjacking via iframes.",
    },
    {
        "header": "X-Content-Type-Options",
        "severity": "Low",
        "remediation": "Set X-Content-Type-Options: nosniff to stop browsers from MIME-sniffing responses.",
    },
    {
        "header": "Referrer-Policy",
        "severity": "Low",
        "remediation": "Set a Referrer-Policy (e.g. strict-origin-when-cross-origin) to limit referrer data leakage.",
    },
]


def analyze(response):
    findings = []
    present_headers = {h.lower() for h in response.headers.keys()}

    for entry in EXPECTED_HEADERS:
        if entry["header"].lower() not in present_headers:
            findings.append({
                "type": "Missing Security Header",
                "severity": entry["severity"],
                "url": response.url,
                "method": "GET",
                "payload": "N/A",
                "evidence": f"Response did not include the '{entry['header']}' header.",
                "remediation": entry["remediation"],
            })

    return findings
