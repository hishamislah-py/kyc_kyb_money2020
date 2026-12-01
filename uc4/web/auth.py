"""
The console's demo login: one user, a signed cookie, no user database.

Single-user demo auth for the Money 2020 booth, not production auth. The
customer portal (port 8701) is not behind it - customers keep their own access
links there.

Settings, read from the environment (uc4/.env is loaded by tools/serve.py):

    AUTH_ENABLED     true (default) | false - false opens every console page
    DEMO_USERNAME    money2020@demo.com
    DEMO_PASSWORD    demo@money2020
    SESSION_SECRET   signs the session cookie. Unset: a random secret is made
                     when the server starts, so a restart signs everyone out.

The cookie holds the user name and an expiry, signed with HMAC-SHA256. It is
HttpOnly and SameSite=Lax, and lasts 8 hours from sign-in. Nothing here ever
logs or stores the password.
"""

import base64
import hashlib
import hmac
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestrator import clock                                        # noqa: E402

COOKIE = "wal_console"
SESSION_SECONDS = 8 * 60 * 60
DEFAULT_USERNAME = "money2020@demo.com"
DEFAULT_PASSWORD = "demo@money2020"
LOGIN_PATH = "/login"
LOGOUT_PATH = "/logout"
ERROR_TEXT = "Invalid email or password"

# Made once, when the server module is first imported - i.e. at startup.
_STARTUP_SECRET = secrets.token_bytes(32)

_OFF = ("0", "false", "no", "off")


# A session runs on real time, read through orchestrator/clock.py like every
# other reading of the time - never on the demo clock or a test's fixed one, so
# moving either of those on never signs anyone out.
_REAL_TIME = clock.SystemClock()


def _now() -> float:
    """Seconds since the epoch, in real time."""
    return _REAL_TIME.now().timestamp()


def enabled() -> bool:
    return (os.environ.get("AUTH_ENABLED") or "true").strip().lower() not in _OFF


def username() -> str:
    return os.environ.get("DEMO_USERNAME") or DEFAULT_USERNAME


def _password() -> str:
    return os.environ.get("DEMO_PASSWORD") or DEFAULT_PASSWORD


def _secret() -> bytes:
    configured = os.environ.get("SESSION_SECRET")
    return configured.encode("utf-8") if configured else _STARTUP_SECRET


def check_credentials(email: str, password: str) -> bool:
    """Constant-time on both fields, and both are always compared, so the
    answer takes as long whichever one is wrong. The email is matched without
    regard to case or surrounding spaces, as email addresses are."""
    user_ok = hmac.compare_digest(
        (email or "").strip().lower().encode("utf-8"),
        username().strip().lower().encode("utf-8"))
    pass_ok = hmac.compare_digest((password or "").encode("utf-8"),
                                  _password().encode("utf-8"))
    return user_ok and pass_ok


# -- the session cookie ---------------------------------------------------------

def _sign(payload: bytes) -> str:
    return hmac.new(_secret(), payload, hashlib.sha256).hexdigest()


def make_session(user: str, now: float | None = None) -> str:
    expires = int((now if now is not None else _now()) + SESSION_SECONDS)
    payload = base64.urlsafe_b64encode(f"{user}|{expires}".encode("utf-8"))
    return payload.decode("ascii") + "." + _sign(payload)


def read_session(value: str | None, now: float | None = None) -> str | None:
    """The signed-in user, or None for a missing, tampered or expired cookie."""
    if not value or "." not in value:
        return None
    payload, _, signature = value.rpartition(".")
    if not hmac.compare_digest(signature.encode("ascii", "replace"),
                               _sign(payload.encode("ascii", "replace")).encode("ascii")):
        return None
    try:
        user, _, expires = base64.urlsafe_b64decode(payload).decode("utf-8").rpartition("|")
        if int(expires) < (now if now is not None else _now()):
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    return user or None


def session_cookie(user: str) -> str:
    return (COOKIE + "=" + make_session(user) + "; Path=/; Max-Age="
            + str(SESSION_SECONDS) + "; HttpOnly; SameSite=Lax")


def clear_cookie() -> str:
    return COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"


# -- which requests need it -----------------------------------------------------

def is_public(path: str) -> bool:
    """The login page, the login/logout endpoints and static assets."""
    return path in (LOGIN_PATH, LOGOUT_PATH) or path.startswith("/static/")


def is_api(path: str) -> bool:
    """Requests a script or a download makes rather than a page: they get a
    401 with JSON, not a redirect to a sign-in page they cannot show."""
    return (path.startswith("/api/") or path.startswith("/doc/")
            or path.endswith(".json"))


def safe_next(target: str | None) -> str:
    """Where to go after signing in: a path on this site, never another site.
    "//evil.example" and "/\\evil.example" are both read by browsers as another
    host, so they are refused along with anything absolute."""
    if (not target or not target.startswith("/") or target.startswith("//")
            or target.startswith("/\\") or target.startswith(LOGIN_PATH)
            or target.startswith(LOGOUT_PATH) or any(c in target for c in "\r\n")):
        return "/"
    return target
