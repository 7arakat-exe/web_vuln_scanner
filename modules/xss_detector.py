import uuid
import requests

XSS_MARKER_TEMPLATE = "<xsschk{token}>alert('xsschk{token}')</xsschk{token}>"


def build_payload():
    token = uuid.uuid4().hex[:8]
    return token, XSS_MARKER_TEMPLATE.format(token=token)


def test_form(session, form, base_url):
    findings = []
    method = form["method"].lower()
    action = form["action"] or base_url

    token, payload = build_payload()
    data = {}
    for field in form["inputs"]:
        if not field["name"]:
            continue
        data[field["name"]] = payload

    try:
        if method == "post":
            resp = session.post(action, data=data, timeout=10)
        else:
            resp = session.get(action, params=data, timeout=10)
    except requests.RequestException:
        return findings

    if payload in resp.text:
        findings.append({
            "type": "Reflected Cross-Site Scripting (XSS)",
            "severity": "High",
            "url": action,
            "method": method.upper(),
            "payload": payload,
            "evidence": f"Unescaped marker 'xsschk{token}' was reflected in the response body.",
            "remediation": (
                "HTML-encode all user-supplied output before rendering it. "
                "Prefer templating engines with auto-escaping enabled by default, "
                "and apply a Content-Security-Policy as defense in depth."
            ),
        })

    return findings


def test_get_param(session, url, param_name):
    findings = []
    token, payload = build_payload()

    try:
        resp = session.get(url, params={param_name: payload}, timeout=10)
    except requests.RequestException:
        return findings

    if payload in resp.text:
        findings.append({
            "type": "Reflected Cross-Site Scripting (XSS)",
            "severity": "High",
            "url": resp.url,
            "method": "GET",
            "payload": payload,
            "evidence": f"Unescaped marker 'xsschk{token}' was reflected in the response body.",
            "remediation": (
                "HTML-encode all user-supplied output before rendering it. "
                "Prefer templating engines with auto-escaping enabled by default, "
                "and apply a Content-Security-Policy as defense in depth."
            ),
        })
    return findings
