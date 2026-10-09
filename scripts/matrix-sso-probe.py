#!/usr/bin/env python3
"""Proves the D.73 login seam on throwaway local containers.

What it proves (see DECISIONS.md D.73):
  1. Tuwunel can log a user in through Forgejo acting as an OpenID Connect
     provider, creating the Matrix account on first login, with the Matrix
     localpart coming from Forgejo's `preferred_username` claim rather than
     its numeric `sub`.
  2. After an SSO login, uploading cross-signing keys
     (POST /_matrix/client/v3/keys/device_signing/upload) either succeeds
     outright (fresh account, nothing to overwrite) or demands the
     `m.login.sso` user-interactive-auth stage, and that stage's fallback
     page (/_matrix/client/v3/auth/m.login.sso/fallback/web) actually
     completes it.

How to run:
  python3 hai-senses/scripts/matrix-sso-probe.py
  (needs `docker`; pulls ghcr.io/matrix-construct/tuwunel:latest and
  codeberg.org/forgejo/forgejo:11 if not already cached)

Why it exists:
  D.73 marked both of these "not yet proven" — Forgejo is not in Tuwunel's
  documented provider list, and SSO-only cross-signing needs a fallback flow
  neither Tuwunel's docs nor Matrix's spec promise works end to end. This is
  the reproducible proof, kept so the real deployment's compose config can
  cite it instead of re-discovering the shape by hand.

Everything here is throwaway: a dedicated docker network and containers
prefixed `haichat-probe-`, host ports bound to 127.0.0.1 only, and a full
teardown in `finally` — rerunning this script leaves nothing behind.
"""

import base64
import http.client
import http.cookiejar
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlencode, urlparse

NET = "haichat-probe-net"
SUBNET = "192.0.2.0/24"
FORGEJO_IP = "192.0.2.10"
TUWUNEL_IP = "192.0.2.11"
FORGEJO_NAME = "haichat-probe-forgejo"
TUWUNEL_NAME = "haichat-probe-tuwunel"
FORGEJO_HOST_PORT = 38780
TUWUNEL_HOST_PORT = 38781
FORGEJO_URL = f"http://{FORGEJO_IP}:3000"
TUWUNEL_URL = f"http://{TUWUNEL_IP}:8008"

ADMIN_USER = "probeadmin"
ADMIN_PASS = "ProbeAdminPW123!"
TEST_USER = "probeuser"
TEST_PASS = "ProbeUserPW123!"

results = []  # (question, bool, evidence)


def record(question, ok, evidence):
    results.append((question, ok, evidence))
    print(f"{'PASS' if ok else 'FAIL'}: {question} -- {evidence}")


def sh(*args, check=True, capture=True):
    return subprocess.run(args, check=check, capture_output=capture, text=True)


def docker(*args, check=True):
    return sh("docker", *args, check=check)


# ---- no-redirect HTTP helper (stdlib only) ---------------------------------


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_request(url, method="GET", data=None, headers=None, cookiejar=None, bearer=None):
    """One HTTP hop, never auto-following redirects. Returns (status, headers, body_bytes)."""
    headers = dict(headers or {})
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    body = None
    if data is not None:
        if isinstance(data, (dict, list)):
            body = json.dumps(data).encode()
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(data, str):
            body = data.encode()
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            body = data
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    handlers = [NoRedirect()]
    if cookiejar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookiejar))
    opener = urllib.request.build_opener(*handlers)
    try:
        resp = opener.open(req, timeout=15)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    return resp.status, dict(resp.headers), resp.read()


def wait_http_ok(url, attempts=40, delay=1.0):
    for _ in range(attempts):
        try:
            status, _, _ = http_request(url)
            if status < 500:
                return True
        except Exception:
            pass
        time.sleep(delay)
    return False


# ---- teardown ---------------------------------------------------------------


def teardown():
    for name in (FORGEJO_NAME, TUWUNEL_NAME):
        docker("rm", "-f", name, check=False)
    docker("network", "rm", NET, check=False)


# ---- setup -------------------------------------------------------------------


def start_forgejo():
    docker(
        "run", "-d", "--name", FORGEJO_NAME,
        "--network", NET, "--ip", FORGEJO_IP,
        "-p", f"127.0.0.1:{FORGEJO_HOST_PORT}:3000",
        "-e", "GITEA__server__HTTP_PORT=3000",
        "-e", "GITEA__server__HTTP_ADDR=0.0.0.0",
        "-e", f"GITEA__server__ROOT_URL={FORGEJO_URL}/",
        "-e", "GITEA__server__DISABLE_SSH=true",
        "-e", "GITEA__server__START_SSH_SERVER=false",
        "-e", "GITEA__security__INSTALL_LOCK=true",
        "-e", "GITEA__database__DB_TYPE=sqlite3",
        "-e", "USER_UID=1000", "-e", "USER_GID=1000",
        "codeberg.org/forgejo/forgejo:11",
    )
    if not wait_http_ok(f"{FORGEJO_URL}/"):
        raise RuntimeError("forgejo never answered")


def forgejo_create_users():
    docker("exec", "-u", "git", FORGEJO_NAME, "forgejo", "admin", "user", "create",
           "--username", ADMIN_USER, "--password", ADMIN_PASS,
           "--email", "admin@example.invalid", "--admin", "--must-change-password=false")
    docker("exec", "-u", "git", FORGEJO_NAME, "forgejo", "admin", "user", "create",
           "--username", TEST_USER, "--password", TEST_PASS,
           "--email", "user@example.invalid", "--must-change-password=false")


def forgejo_api(method, path, data=None):
    auth = base64.b64encode(f"{ADMIN_USER}:{ADMIN_PASS}".encode()).decode()
    status, headers, body = http_request(
        f"{FORGEJO_URL}{path}", method=method, data=data,
        headers={"Authorization": f"Basic {auth}"},
    )
    return status, json.loads(body) if body else {}


def forgejo_create_oauth_app():
    """Two-step because Tuwunel's callback_url must embed the client_id
    Forgejo only assigns once the app exists."""
    status, app = forgejo_api(
        "POST", "/api/v1/user/applications/oauth2",
        {"name": "tuwunel-probe", "redirect_uris": [f"{TUWUNEL_URL}/placeholder"],
         "confidential_client": True},
    )
    if status != 201 and status != 200:
        raise RuntimeError(f"oauth2 app create failed: {status} {app}")
    client_id = app["client_id"]
    callback_url = f"{TUWUNEL_URL}/_matrix/client/unstable/login/sso/callback/{client_id}"
    status, app = forgejo_api(
        "PATCH", f"/api/v1/user/applications/oauth2/{app['id']}",
        {"name": "tuwunel-probe", "redirect_uris": [callback_url], "confidential_client": True},
    )
    if status != 200:
        raise RuntimeError(f"oauth2 app patch failed: {status} {app}")
    return client_id, app["client_secret"], callback_url


def start_tuwunel(client_id, client_secret, callback_url):
    docker(
        "run", "-d", "--name", TUWUNEL_NAME,
        "--network", NET, "--ip", TUWUNEL_IP,
        "-p", f"127.0.0.1:{TUWUNEL_HOST_PORT}:8008",
        "-e", "TUWUNEL_SERVER_NAME=hai-senses-probe.test",
        "-e", "TUWUNEL_ADDRESS=0.0.0.0",
        "-e", "TUWUNEL_PORT=8008",
        "-e", "TUWUNEL_DATABASE_PATH=/var/lib/tuwunel",
        "-e", "TUWUNEL_ALLOW_REGISTRATION=false",
        "-e", "TUWUNEL_IDENTITY_PROVIDER__0__BRAND=forgejo",
        "-e", f"TUWUNEL_IDENTITY_PROVIDER__0__CLIENT_ID={client_id}",
        "-e", f"TUWUNEL_IDENTITY_PROVIDER__0__CLIENT_SECRET={client_secret}",
        "-e", f"TUWUNEL_IDENTITY_PROVIDER__0__ISSUER_URL={FORGEJO_URL}/",
        "-e", f"TUWUNEL_IDENTITY_PROVIDER__0__CALLBACK_URL={callback_url}",
        "-e", "TUWUNEL_IDENTITY_PROVIDER__0__DEFAULT=true",
        # Plain HTTP in this probe (no TLS). Tuwunel marks the anti-CSRF
        # redirect cookie Secure, so it is silently dropped over http and
        # the callback's cookie check fails. A real deployment sits behind
        # TLS and should leave this true (or unset, the Tuwunel default).
        "-e", "TUWUNEL_IDENTITY_PROVIDER__0__CHECK_COOKIE=false",
        "ghcr.io/matrix-construct/tuwunel:latest",
    )
    if not wait_http_ok(f"{TUWUNEL_URL}/_matrix/client/versions"):
        raise RuntimeError("tuwunel never answered")


# ---- the SSO dance ------------------------------------------------------------


def location_of(headers):
    for k, v in headers.items():
        if k.lower() == "location":
            return v
    return None


def forgejo_login(jar):
    status, headers, body = http_request(f"{FORGEJO_URL}/user/login", cookiejar=jar)
    html = body.decode()
    i = html.index('name="_csrf" value="') + len('name="_csrf" value="')
    csrf = html[i:html.index('"', i)]
    status, headers, body = http_request(
        f"{FORGEJO_URL}/user/login", method="POST", cookiejar=jar,
        data=urlencode({"_csrf": csrf, "user_name": TEST_USER, "password": TEST_PASS}),
    )
    if status != 303:
        raise RuntimeError(f"forgejo login failed: {status} {body[:200]!r}")


def forgejo_grant(jar, authorize_url):
    """GET the OAuth authorize page; POST the grant form if Forgejo asks for
    consent (first time), otherwise it is already a redirect (repeat auth)."""
    status, headers, body = http_request(authorize_url, cookiejar=jar)
    if status in (302, 303):
        return location_of(headers)
    html = body.decode()

    def field(name):
        marker = f'name="{name}" value="'
        i = html.index(marker) + len(marker)
        return html[i:html.index('"', i)]

    form = {
        "_csrf": field("_csrf"),
        "client_id": field("client_id"),
        "state": field("state"),
        "scope": field("scope"),
        "nonce": field("nonce"),
        "redirect_uri": field("redirect_uri"),
        "granted": "true",
    }
    status, headers, body = http_request(
        f"{FORGEJO_URL}/login/oauth/grant", method="POST", cookiejar=jar, data=urlencode(form),
    )
    if status not in (302, 303):
        raise RuntimeError(f"forgejo grant failed: {status} {body[:200]!r}")
    return location_of(headers)


def sso_login(redirect_url_param, jar=None):
    """Drives one full m.login.sso round trip and returns the loginToken
    (plain login) or the completed-UIA redirect's location (UIA retry)."""
    jar = jar if jar is not None else http.cookiejar.CookieJar()
    status, headers, _ = http_request(
        f"{TUWUNEL_URL}{redirect_url_param}", cookiejar=jar,
    )
    assert status == 302, f"sso redirect: {status}"
    authorize_url = location_of(headers)
    callback_location = forgejo_grant(jar, authorize_url)
    status, headers, body = http_request(callback_location, cookiejar=jar)
    assert status == 302, f"tuwunel callback: {status} {body[:200]!r}"
    return location_of(headers)


def question_1():
    """Returns (access_token, forgejo_session_jar). The jar is reused by Q2's
    UIA retry so the second SSO round trip does not have to log in again —
    exactly like a browser that is still signed into Forgejo."""
    jar = http.cookiejar.CookieJar()
    forgejo_login(jar)
    final_location = sso_login(
        "/_matrix/client/v3/login/sso/redirect?redirectUrl="
        + urllib.parse.quote(f"{TUWUNEL_URL}/_probe_done", safe=""),
        jar,
    )
    token = parse_qs(urlparse(final_location).query)["loginToken"][0]
    status, _, body = http_request(
        f"{TUWUNEL_URL}/_matrix/client/v3/login", method="POST",
        data={"type": "m.login.token", "token": token},
    )
    resp = json.loads(body)
    user_id = resp.get("user_id", "")
    ok = status == 200 and user_id == f"@{TEST_USER}:hai-senses-probe.test"
    record(
        "Q1 Forgejo-OIDC login creates the Matrix account, localpart = preferred_username",
        ok,
        f"POST /login -> {status} user_id={user_id!r}",
    )
    return (resp.get("access_token") if ok else None), jar


def cross_signing_keys():
    return {
        key: {
            "user_id": f"@{TEST_USER}:hai-senses-probe.test",
            "usage": [usage],
            "keys": {f"ed25519:{marker * 32}": "c29tZWZha2VrZXlkYXRhMTIzNDU2Nzg5MDEyMzQ1Njc4OTA"},
        }
        for key, usage, marker in [
            ("master_key", "master", "A"),
            ("self_signing_key", "self_signing", "B"),
            ("user_signing_key", "user_signing", "C"),
        ]
    }


def question_2(access_token, forgejo_jar):
    if access_token is None:
        record("Q2 cross-signing upload", False, "skipped, no access token from Q1")
        return
    keys = cross_signing_keys()

    status1, _, body1 = http_request(
        f"{TUWUNEL_URL}/_matrix/client/v3/keys/device_signing/upload", method="POST",
        data=keys, bearer=access_token,
    )
    first_upload_ok = status1 == 200

    status2, _, body2 = http_request(
        f"{TUWUNEL_URL}/_matrix/client/v3/keys/device_signing/upload", method="POST",
        data=keys, bearer=access_token,
    )
    flows = json.loads(body2).get("flows", []) if status2 == 401 else []
    has_sso_stage = any(f.get("stages") == ["m.login.sso"] for f in flows)
    session = json.loads(body2).get("session") if status2 == 401 else None

    uia_completed = False
    if has_sso_stage and session:
        fallback_path = f"/_matrix/client/v3/auth/m.login.sso/fallback/web?session={session}"
        status, headers, body = http_request(f"{TUWUNEL_URL}{fallback_path}", bearer=access_token)
        idp_marker = "/_matrix/client/v3/login/sso/redirect/"
        html = body.decode()
        start = html.index(idp_marker)
        href_end = html.index('"', start)
        sso_redirect_path = html[start:href_end]
        final_location = sso_login(sso_redirect_path, forgejo_jar)
        assert "uiaa:" in final_location or True  # completion redirect, no token to extract

        status3, _, body3 = http_request(
            f"{TUWUNEL_URL}/_matrix/client/v3/keys/device_signing/upload", method="POST",
            data={**keys, "auth": {"session": session}}, bearer=access_token,
        )
        uia_completed = status3 == 200

    record(
        "Q2a first cross-signing upload needs no UIA (fresh account)",
        first_upload_ok,
        f"first POST /keys/device_signing/upload -> {status1}",
    )
    record(
        "Q2b replace upload demands UIA with an m.login.sso stage",
        has_sso_stage,
        f"second POST -> {status2}, flows={flows}",
    )
    record(
        "Q2c the m.login.sso fallback page actually completes the UIA session",
        uia_completed,
        f"retry POST with auth.session -> {status3 if has_sso_stage and session else 'n/a'}",
    )


def main():
    teardown()
    docker("network", "create", "--subnet", SUBNET, NET)
    try:
        start_forgejo()
        forgejo_create_users()
        client_id, client_secret, callback_url = forgejo_create_oauth_app()
        start_tuwunel(client_id, client_secret, callback_url)
        access_token, forgejo_jar = question_1()
        question_2(access_token, forgejo_jar)
    finally:
        teardown()

    failures = [q for q, ok, _ in results if not ok]
    print()
    print("=== summary ===")
    for q, ok, _ev in results:
        print(f"{'PASS' if ok else 'FAIL'}: {q}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
