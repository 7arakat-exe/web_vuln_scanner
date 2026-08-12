#DVWA specific

import re
from urllib.parse import urljoin

import requests


def _extract_user_token(html):
    match = re.search(r"name='user_token'\s+value='([a-f0-9]+)'", html)
    if not match:
        match = re.search(r'name="user_token"\s+value="([a-f0-9]+)"', html)
    return match.group(1) if match else None


def dvwa_login(base_url, username="admin", password="password"):
    """Log into DVWA and return an authenticated requests.Session."""
    session = requests.Session()
    login_url = urljoin(base_url, "/login.php")

    resp = session.get(login_url, timeout=10)
    token = _extract_user_token(resp.text)
    if not token:
        raise RuntimeError(
            "Could not find DVWA's CSRF token on the login page. "
            "Is the target actually DVWA, and is it reachable at " + login_url + "?"
        )

    resp = session.post(login_url, data={
        "username": username,
        "password": password,
        "Login": "Login",
        "user_token": token,
    }, timeout=10)

    if "login.php" in resp.url and "index.php" not in resp.url:
        raise RuntimeError(
            "Login appears to have failed — check DVWA username/password."
        )

    print(f"[+] Logged into DVWA as '{username}'")
    return session


def dvwa_set_security_level(session, base_url, level="low"):
    security_url = urljoin(base_url, "/security.php")
    resp = session.get(security_url, timeout=10)
    token = _extract_user_token(resp.text)

    session.post(security_url, data={
        "security": level,
        "seclev_submit": "Submit",
        "user_token": token,
    }, timeout=10)
    print(f"[+] DVWA security level set to '{level}'")
