"""
The console's demo login (web/auth.py).

One user, a signed session cookie, no user database. Every console page, file
and action needs it; only /login, /logout and /static/ are open. A signed-out
page request goes to /login, and a JSON or file request answers 401 with JSON.

Run: python -m pytest tests/test_login.py -q
"""

import json
import sys
import threading
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import data                                                  # noqa: E402
from web import auth, server                                          # noqa: E402
import console_login                                                  # noqa: E402

CASE = "WAL-ONB-0001"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    path = tmp_path_factory.mktemp("login") / "onboarding.db"
    data.reset_demo(path)
    server.drop_connection()
    server._conn = data.connect(path)
    httpd = server.serve(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    server.drop_connection()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    """A cookie-keeping browser that does not follow redirects."""

    def __init__(self, base):
        self.base = base
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())

    def go(self, path, fields=None):
        body = urlencode(fields).encode() if fields is not None else None
        try:
            with self.opener.open(self.base + path, body) as r:
                return r.status, r.headers, r.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read().decode("utf-8")

    def login(self, email, password, next_url="/"):
        return self.go("/login", {"email": email, "password": password, "next": next_url})

    def session(self):
        return next((c for c in self.jar if c.name == auth.COOKIE), None)


GOOD = console_login.CREDENTIALS


# ---------------------------------------------------------------------------
# Signing in
# ---------------------------------------------------------------------------

def test_the_login_page_is_in_the_console_theme_and_names_the_app(site):
    status, headers, page = Browser(site).go("/login")
    assert status == 200
    for sheet in ("/static/theme.css", "/static/components.css", "/static/app.css"):
        assert f'href="{sheet}"' in page
    assert 'class="rail' not in page and 'class="theme-toggle"' in page
    assert "Wallester UC4" in page
    assert "KYC / KYB Onboarding</h1>" in page and "Sign in to continue" in page
    assert 'type="email"' in page and 'type="password"' in page
    assert 'class="btn btn--primary btn--wide" type="submit">Sign in<' in page
    assert "Invalid email or password" not in page
    assert "Sign out" not in page


def test_a_successful_login_sets_a_signed_httponly_cookie_and_opens_the_dashboard(site):
    b = Browser(site)
    status, headers, _ = b.login(GOOD["email"], GOOD["password"])
    assert (status, headers["Location"]) == (303, "/")
    cookie = headers["Set-Cookie"]
    assert cookie.startswith(auth.COOKIE + "=")
    for part in ("HttpOnly", "SameSite=Lax", f"Max-Age={8 * 60 * 60}", "Path=/"):
        assert part in cookie
    assert auth.DEFAULT_PASSWORD not in cookie
    status, _, page = b.go("/")
    assert status == 200 and "Operations dashboard" in page
    assert GOOD["email"] in page and 'href="/logout">Sign out</a>' in page


def test_after_login_it_returns_to_the_page_first_asked_for(site):
    b = Browser(site)
    status, headers, _ = b.go(f"/case/{CASE}?tab=Risk")
    assert status == 303
    where = headers["Location"]
    assert urlparse(where).path == "/login"
    asked = parse_qs(urlparse(where).query)["next"][0]
    assert asked == f"/case/{CASE}?tab=Risk"
    _, page_headers, page = b.go(where)
    assert f'name="next" value="/case/{CASE}?tab=Risk"' in page
    status, headers, _ = b.login(GOOD["email"], GOOD["password"], asked)
    assert (status, headers["Location"]) == (303, f"/case/{CASE}?tab=Risk")


@pytest.mark.parametrize("next_url", ["https://evil.example/", "//evil.example/",
                                      "/\\evil.example", "javascript:alert(1)"])
def test_the_return_address_never_leaves_the_site(site, next_url):
    status, headers, _ = Browser(site).login(GOOD["email"], GOOD["password"], next_url)
    assert (status, headers["Location"]) == (303, "/")


@pytest.mark.parametrize("email, password", [
    (GOOD["email"], "wrong-password"),                 # wrong password
    ("someone@demo.com", GOOD["password"]),            # wrong username
    ("", ""),
])
def test_a_failed_login_says_only_invalid_email_or_password(site, email, password):
    b = Browser(site)
    status, headers, page = b.login(email, password)
    assert status == 401
    assert "Set-Cookie" not in headers and b.session() is None
    assert '<div class="note note--bad login__error" role="alert">' \
           "Invalid email or password</div>" in page
    # Neither field is singled out, and the password is never sent back.
    assert page.count('aria-invalid="true"') == 2
    assert password == "" or password not in page
    # Still signed out.
    assert b.go("/")[0] == 303


def test_the_email_is_matched_without_regard_to_case_or_spaces(site):
    status, _, _ = Browser(site).login("  Money2020@Demo.com ", GOOD["password"])
    assert status == 303


def test_signed_in_the_login_page_goes_straight_on(site):
    b = Browser(site)
    b.login(GOOD["email"], GOOD["password"])
    status, headers, _ = b.go("/login?next=/queue")
    assert (status, headers["Location"]) == (303, "/queue")


# ---------------------------------------------------------------------------
# What is protected
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/", "/queue", "/reuse", f"/case/{CASE}",
                                  f"/customer/{CASE}", f"/export/{CASE}", "/no-such-page"])
def test_a_protected_page_redirects_to_login_when_signed_out(site, path):
    status, headers, body = Browser(site).go(path)
    assert status == 303 and body == ""
    where = urlparse(headers["Location"])
    assert where.path == "/login" and parse_qs(where.query)["next"] == [path]


@pytest.mark.parametrize("path", [f"/export/{CASE}.json", "/doc/DOC-0001", "/api/anything"])
def test_a_protected_api_route_answers_401_json_when_signed_out(site, path):
    status, headers, body = Browser(site).go(path)
    assert status == 401
    assert headers["Content-Type"].startswith("application/json")
    assert json.loads(body) == {"error": "authentication required"}


def test_the_json_export_works_once_signed_in(site):
    b = Browser(site)
    b.login(GOOD["email"], GOOD["password"])
    status, headers, body = b.go(f"/export/{CASE}.json")
    assert status == 200 and json.loads(body)


def test_an_action_posted_while_signed_out_does_nothing_and_goes_to_login(site):
    b = Browser(site)
    status, headers, _ = b.go("/action/reset", {"back": "/queue"})
    assert status == 303
    where = urlparse(headers["Location"])
    assert where.path == "/login" and parse_qs(where.query)["next"] == ["/queue"]


def test_static_assets_load_without_login(site):
    for asset, kind in (("/static/app.css", "text/css"), ("/static/theme.css", "text/css"),
                        ("/static/app.js", "text/javascript")):
        status, headers, body = Browser(site).go(asset)
        assert status == 200 and headers["Content-Type"].startswith(kind) and body, asset


@pytest.mark.parametrize("path", ["/static/no-such-file.css", "/static/../server.py",
                                  "/favicon.ico"])
def test_an_open_path_that_finds_nothing_shows_no_console_data(site, path):
    status, headers, body = Browser(site).go(path)
    assert status == 404 and headers["Content-Type"].startswith("text/plain")
    assert "WAL-ONB" not in body and "rail" not in body


@pytest.mark.parametrize("value", [
    None, "", "garbage", "abc.def",
    # The right shape, signed with another secret.
    "bW9uZXkyMDIwQGRlbW8uY29tfDk5OTk5OTk5OTk=." + "0" * 64,
])
def test_a_missing_or_forged_session_cookie_is_refused(site, value):
    b = Browser(site)
    req = urllib.request.Request(site + "/queue",
                                 headers={"Cookie": f"{auth.COOKIE}={value}"} if value else {})
    try:
        status = b.opener.open(req).status
    except urllib.error.HTTPError as err:
        status = err.code
    assert status == 303


# ---------------------------------------------------------------------------
# Signing out, and the session itself
# ---------------------------------------------------------------------------

def test_sign_out_clears_the_session_and_returns_to_login(site):
    b = Browser(site)
    b.login(GOOD["email"], GOOD["password"])
    assert b.go("/")[0] == 200
    status, headers, _ = b.go("/logout")
    assert (status, headers["Location"]) == (303, "/login")
    assert "Max-Age=0" in headers["Set-Cookie"] and headers["Set-Cookie"].startswith(
        auth.COOKIE + "=;")
    assert b.session() is None
    assert b.go("/")[0] == 303


def test_a_session_ends_after_eight_hours():
    start = 1_000_000.0
    value = auth.make_session(auth.DEFAULT_USERNAME, now=start)
    assert auth.read_session(value, now=start + 8 * 60 * 60 - 1) == auth.DEFAULT_USERNAME
    assert auth.read_session(value, now=start + 8 * 60 * 60 + 1) is None


def test_a_tampered_session_is_refused():
    value = auth.make_session(auth.DEFAULT_USERNAME)
    payload, _, signature = value.rpartition(".")
    assert auth.read_session(payload + "." + ("0" if signature[0] != "0" else "1")
                             + signature[1:]) is None


def test_credentials_and_secret_come_from_the_environment(site, monkeypatch):
    monkeypatch.setenv("DEMO_USERNAME", "booth@demo.com")
    monkeypatch.setenv("DEMO_PASSWORD", "another-one")
    monkeypatch.setenv("SESSION_SECRET", "fixed-secret-for-this-test")
    assert Browser(site).login(GOOD["email"], GOOD["password"])[0] == 401
    b = Browser(site)
    assert b.login("booth@demo.com", "another-one")[0] == 303
    assert b.go("/")[0] == 200
    # A configured secret signs the cookie, so it holds across a restart.
    monkeypatch.setattr(auth, "_STARTUP_SECRET", b"a-different-startup-secret")
    assert b.go("/")[0] == 200


def test_auth_enabled_false_opens_the_console(site, monkeypatch):
    monkeypatch.setenv("AUTH_ENABLED", "false")
    b = Browser(site)
    status, _, page = b.go("/")
    assert status == 200 and "Sign out" not in page
    assert b.go(f"/export/{CASE}.json")[0] == 200
    assert b.go("/login")[0] == 303


def test_the_password_is_never_logged(site, capsys):
    Browser(site).login(GOOD["email"], GOOD["password"])
    Browser(site).login(GOOD["email"], "a-wrong-guess")
    err = capsys.readouterr().err
    assert "POST /login" in err
    assert GOOD["password"] not in err and "a-wrong-guess" not in err
