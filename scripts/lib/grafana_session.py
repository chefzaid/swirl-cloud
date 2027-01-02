"""Grafana's admin API through a short sign-in session of the break-glass admin.

Grafana refuses HTTP basic authentication (GF_AUTH_BASIC_ENABLED=false), and a
service account cannot be a server administrator, which listing every account
with its server-administrator flag needs. So the local `admin` signs in through
the login form, the session cookie authenticates the reads, and signing out
revokes the session at the end. The password travels in the request body
only, never in a process argument, and is never printed or stored.
"""
from contextlib import contextmanager
import json
import sys
import urllib.error
import urllib.request

COOKIE = "grafana_session"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Signing out redirects to Keycloak's logout; that redirect is not followed."""

    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def _logout_grafana(base, cookie, opener):
    try:
        opener.open(urllib.request.Request(base + "/logout", headers={"Cookie": cookie}), timeout=30).close()
    except urllib.error.HTTPError as error:
        with error:
            if error.code != 302:
                print(f"[WARN] Grafana sign-out answered {error.code}; the session expires on its own.", file=sys.stderr)
    except OSError as error:
        print(f"[WARN] Grafana sign-out failed ({error}); the session expires on its own.", file=sys.stderr)


def _grafana_get(base, cookie, opener, path):
    request = urllib.request.Request(base + path, headers={"Cookie": cookie, "Accept": "application/json"})
    try:
        with opener.open(request, timeout=30) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise RuntimeError(f"Grafana response for {path} exceeded {MAX_RESPONSE_BYTES} byte safety limit")
            return response.status, json.loads(raw or b"null")
    except urllib.error.HTTPError as error:
        with error:
            return error.code, None


@contextmanager
def session(base, password, user="admin", opener=OPENER):
    """A get(path) -> (status, JSON or None) signed in to Grafana at base for the block."""
    login = urllib.request.Request(base + "/login", data=json.dumps({"user": user, "password": password}).encode(),
                                   headers={"Content-Type": "application/json", "Accept": "application/json"},
                                   method="POST")
    try:
        with opener.open(login, timeout=30) as response:
            cookies = response.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as error:
        with error:
            raise RuntimeError(f"Grafana refused the {user} sign-in (HTTP {error.code})") from None
    cookie = next((c.split(";", 1)[0] for c in cookies if c.startswith(COOKIE + "=")), None)
    if not cookie:
        raise RuntimeError("Grafana's sign-in returned no session")

    try:
        yield lambda path: _grafana_get(base, cookie, opener, path)
    finally:
        _logout_grafana(base, cookie, opener)
