"""
Signing a test's browser in to the console, through the real /login route.

The console is behind the demo login (web/auth.py), and tests keep it switched
on: a test that drives the console signs in first, the way a presenter does,
rather than turning auth off.

    opener = console_login.opener(base, NoRedirect())     # a new signed-in opener
    console_login.sign_in(existing_opener, base)          # sign an opener in
    console_login.session_cookie(base)                    # "wal_console=..." for
                                                          # a hand-set Cookie header
"""

import sys
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from web import auth                                                  # noqa: E402

CREDENTIALS = {"email": auth.DEFAULT_USERNAME, "password": auth.DEFAULT_PASSWORD}


def _jar(opener) -> CookieJar:
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            return handler.cookiejar
    raise AssertionError("the opener keeps no cookies, so it cannot stay signed in")


def sign_in(opener, base: str):
    """Post the login form; the session cookie lands in the opener's jar."""
    body = urlencode(CREDENTIALS).encode("utf-8")
    try:
        with opener.open(base + auth.LOGIN_PATH, data=body) as r:
            r.read()
    except urllib.error.HTTPError as err:       # a 303 an opener did not follow
        assert err.code == 303, f"sign-in answered {err.code}"
    assert any(c.name == auth.COOKIE for c in _jar(opener)), "sign-in set no session cookie"
    return opener


def opener(base: str, *handlers):
    """A cookie-keeping opener over `handlers`, already signed in."""
    return sign_in(urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar()), *handlers), base)


def session_cookie(base: str) -> str:
    """The console session as a Cookie header fragment, for a test that sets
    its own Cookie header (which takes the place of the jar's)."""
    jar_opener = opener(base)
    cookie = next(c for c in _jar(jar_opener) if c.name == auth.COOKIE)
    return cookie.name + "=" + cookie.value
