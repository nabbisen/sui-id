#!/usr/bin/env python3.14
"""Browser smoke job (RFC 153 S8, G25). Signs in through a real headless
Chromium, driven over raw W3C WebDriver HTTP (no Selenium), against a
`sui-id dev` server and a second-origin stub application, to catch a
regression of RFC 153's redirect chain back to a plain 303 -- a property
only a real browser enforces (CSP `form-action 'self'`, a `Refresh`
header, the browser's own address bar), so no oneshot or unit test sees
it. Built from the architect's prototype at
rfcs/handoffs/153-the-browser-returns-to-the-application/browser-smoke-prototype-2026-12-11.py.

Three cases, each a fresh browser profile (a first sign-in):
  e1  no prompt: the dev client's ConsentPolicy is None, so sign-in
      crosses RFC 153's E1 straight to the application.
  e6  prompt=consent, approve: E1 lands on sui-id's own consent page
      instead; approving crosses E6.
  e5  prompt=consent, deny: as e6, but denying crosses E5
      (error=access_denied, same state, no code).

A fourth, unrelated case (RFC 155 F23): signs in as the seeded dev
admin and submits the authenticator-disable form, to catch a
regression of its confirmation dialog -- the server's CSP
(`script-src 'self'`) blocks an inline `onsubmit` handler the same
way it blocks an inline `<script>` block, so the dialog silently
never appeared in a real browser, a property no oneshot or unit test
(HTML body content only) can see either. Asserts the dialog's own
text (read over WebDriver's `alert/text`), not just that some dialog
appeared, then dismisses it and confirms the authenticator is still
enabled.

Stdlib only. Usage: python3.14 scripts/browser-smoke.py --bin PATH
[--driver PATH]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

DEADLINE = 30.0

# The three RFC 153 S8 cases: (name, prompt_consent, decision).
CASES: tuple[tuple[str, bool, str], ...] = (
    ("e1", False, "approve"),
    ("e6", True, "approve"),
    ("e5", True, "deny"),
)


class Fail(Exception):
    pass


# ---------- Pure helpers (unit-tested without a browser) ------------------


def resolve_driver(explicit: str | None, environ: dict) -> str:
    """`--driver`, else `$CHROMEWEBDRIVER/chromedriver`, else `chromedriver`
    on PATH. A source that is *given* (`--driver`, or a set
    `CHROMEWEBDRIVER`) is used as-is: if it does not resolve to an
    executable, that is exit 2, naming that source -- it does not fall
    through to the next one. Only a genuinely absent source falls
    through; if every source is absent or empty, exit 2 names all
    three -- there is no fourth, silent way to skip the job."""
    if explicit is not None:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return explicit
        print(f"browser-smoke: no chromedriver found: --driver {explicit} does not exist or is not executable", file=sys.stderr)
        sys.exit(2)

    chromewebdriver = environ.get("CHROMEWEBDRIVER")
    if chromewebdriver:
        candidate = os.path.join(chromewebdriver, "chromedriver")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        print(
            f"browser-smoke: no chromedriver found: $CHROMEWEBDRIVER/chromedriver ({candidate}) "
            "does not exist or is not executable",
            file=sys.stderr,
        )
        sys.exit(2)

    found = shutil.which("chromedriver", path=environ.get("PATH"))
    if found:
        return found
    print(
        "browser-smoke: no chromedriver found: --driver (not given); "
        "$CHROMEWEBDRIVER (not set); chromedriver on PATH (not found)",
        file=sys.stderr,
    )
    sys.exit(2)


def parse_client_id(log_text: str) -> str | None:
    """The seeded client's id, from the dev summary's tab-separated
    `client` line (RFC 047's format): `client<TAB>name<TAB>client_id<TAB>...`."""
    for line in log_text.splitlines():
        parts = line.split("\t")
        if parts[0] == "client" and len(parts) >= 3:
            return parts[2]
    return None


def parse_admin_totp_secret(log_text: str) -> str | None:
    """The seeded admin's Base32 TOTP secret, from the dev summary's
    tab-separated `admin totp (base32)` line -- read from what
    `print_seed_summary` actually printed (RFC 155 F28), not from a
    constant duplicated here, so a summary that printed the wrong
    secret would fail this job rather than pass it unnoticed."""
    for line in log_text.splitlines():
        parts = line.split("\t")
        if parts[0] == "admin totp (base32)" and len(parts) >= 2:
            return parts[1]
    return None


def totp_code(secret_b32: str, when: float) -> str:
    """A TOTP code (RFC 6238: HMAC-SHA1, 30s step, 6 digits) for
    `secret_b32` at `when` (unix seconds) -- the same recipe
    release-artifacts.yml uses to sign in as the seeded admin."""
    secret = base64.b32decode(secret_b32)
    step = int(when) // 30
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def tail_text(path: str, n: int = 40) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            lines = f.readlines()
        return "".join(lines[-n:]) or "(empty)"
    except OSError as e:
        return f"(could not read {path}: {e})"


def indent(text: str, prefix: str = "    ") -> str:
    return "\n".join(prefix + line for line in text.splitlines())


# ---------- The stub application (second origin) ---------------------------


class App(http.server.BaseHTTPRequestHandler):
    callbacks: list[dict[str, str]] = []

    def log_message(self, *a) -> None:
        pass

    def do_GET(self) -> None:
        u = urllib.parse.urlparse(self.path)
        if u.path == "/callback":
            App.callbacks.append(dict(urllib.parse.parse_qsl(u.query)))
        body = b"<!doctype html><title>app</title><p>landed"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_ok(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


# ---------- The run, wired to real processes and a real browser -----------


class Smoke:
    def __init__(self, bin_path: str, driver_path: str, work: str) -> None:
        self.bin_path = bin_path
        self.driver_path = driver_path
        self.work = work
        self.idp_port = free_port()
        self.wd_port = free_port()
        self.idp_origin = f"http://127.0.0.1:{self.idp_port}"
        self.redirect = ""  # set once the app's port is known
        self.app_srv: http.server.ThreadingHTTPServer | None = None
        self.idp_proc: subprocess.Popen | None = None
        self.drv_proc: subprocess.Popen | None = None
        self.idp_log_path = os.path.join(work, "sui-id.log")
        self.driver_log_path = os.path.join(work, "chromedriver.log")
        self.versions_printed = False

    # -- process/process-group lifecycle --------------------------------

    def start(self) -> None:
        App.callbacks = []
        self.app_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
        threading.Thread(target=self.app_srv.serve_forever, daemon=True).start()
        app_port = self.app_srv.server_address[1]
        self.redirect = f"http://127.0.0.1:{app_port}/callback"

        seed_path = os.path.join(self.work, "seed.toml")
        with open(seed_path, "w") as f:
            f.write(
                "[[user]]\n"
                'username = "smoke"\n'
                'password = "smoke-smoke-smoke"\n'
                "\n"
                "[[client]]\n"
                'name = "Smoke application"\n'
                f'redirect_uris = ["{self.redirect}"]\n'
                "public = true\n"
                'allowed_scopes = "openid"\n'
            )

        idp_log = open(self.idp_log_path, "w")
        self.idp_proc = subprocess.Popen(
            [self.bin_path, "dev", "--bind", f"127.0.0.1:{self.idp_port}", "--seed", seed_path],
            stdout=idp_log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=self.work,
        )
        idp_log.close()

        self.drv_proc = subprocess.Popen(
            [self.driver_path, f"--port={self.wd_port}", f"--log-path={self.driver_log_path}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        for proc in (self.drv_proc, self.idp_proc):
            if proc is None:
                continue
            proc.terminate()
        for proc in (self.drv_proc, self.idp_proc):
            if proc is None:
                continue
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(10)
        if self.app_srv is not None:
            self.app_srv.shutdown()

    # -- condition-based waits; a dead process fails at once, not after
    # the deadline, since nothing it was gating will ever become true -----

    def _watch(self) -> list[tuple[str, subprocess.Popen, str]]:
        watch = []
        if self.idp_proc is not None:
            watch.append(("sui-id", self.idp_proc, self.idp_log_path))
        if self.drv_proc is not None:
            watch.append(("chromedriver", self.drv_proc, self.driver_log_path))
        return watch

    def wait_until(self, pred: Callable[[], object], what: str):
        end = time.monotonic() + DEADLINE
        while time.monotonic() < end:
            for name, proc, log_path in self._watch():
                code = proc.poll()
                if code is not None:
                    raise Fail(
                        f"{name} exited ({code}) before {what}:\n{indent(tail_text(log_path))}"
                    )
            v = pred()
            if v:
                return v
            time.sleep(0.1)
        raise Fail(f"timed out after {DEADLINE:.0f}s waiting for {what}")

    def wait_ready(self) -> tuple[str, str]:
        """Block until sui-id, the seed, and chromedriver are all ready.
        Returns the seeded client's id and the seeded admin's Base32
        TOTP secret."""
        self.wait_until(
            lambda: http_ok(f"{self.idp_origin}/.well-known/openid-configuration"),
            "sui-id discovery",
        )
        client_id = self.wait_until(
            lambda: parse_client_id(tail_text(self.idp_log_path, n=10_000)),
            "the seed summary's client line",
        )
        admin_totp_secret = self.wait_until(
            lambda: parse_admin_totp_secret(tail_text(self.idp_log_path, n=10_000)),
            "the seed summary's admin totp (base32) line",
        )
        self.wait_until(lambda: http_ok(f"http://127.0.0.1:{self.wd_port}/status"), "chromedriver")
        return client_id, admin_totp_secret

    # -- raw W3C WebDriver JSON-over-HTTP --------------------------------

    def wd(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.wd_port}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())["value"]
        except urllib.error.HTTPError as e:
            body_text = e.read().decode("utf-8", "replace")
            try:
                message = json.loads(body_text).get("value", {}).get("message", body_text)
            except json.JSONDecodeError:
                message = body_text
            raise Fail(f"chromedriver refused {method} {path}: {message}") from None

    def report_versions_once(self, session_value: dict) -> None:
        if self.versions_printed:
            return
        self.versions_printed = True
        browser_version = session_value.get("capabilities", {}).get("browserVersion", "?")
        status = self.wd("GET", "/status")
        driver_version = status.get("build", {}).get("version", "?")
        print(f"browser {browser_version}; chromedriver {driver_version} ({self.driver_path})", file=sys.stderr)

    # -- one case: a fresh profile, a sign-in, an assertion on the exit --

    def run_case(self, name: str, client_id: str, prompt_consent: bool, decision: str) -> str:
        App.callbacks = []
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        )
        state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        params = dict(
            response_type="code",
            client_id=client_id,
            redirect_uri=self.redirect,
            scope="openid",
            state=state,
            nonce=nonce,
            code_challenge=challenge,
            code_challenge_method="S256",
        )
        if prompt_consent:
            params["prompt"] = "consent"

        args = ["--headless=new", "--no-first-run", f"--user-data-dir={os.path.join(self.work, 'profile-' + name)}"]
        caps = {
            "capabilities": {
                "alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {"args": args}}
            }
        }
        session = self.wd("POST", "/session", caps)
        sid = session["sessionId"]
        self.report_versions_once(session)

        def find(css: str):
            try:
                found = self.wd("POST", f"/session/{sid}/element", {"using": "css selector", "value": css})
                return next(iter(found.values()))
            except Fail:
                return None

        def url() -> str:
            return self.wd("GET", f"/session/{sid}/url")

        def click(css: str) -> None:
            element = find(css)
            self.wd("POST", f"/session/{sid}/element/{element}/click", {})

        try:
            try:
                self.wd(
                    "POST",
                    f"/session/{sid}/url",
                    {"url": f"{self.idp_origin}/oauth2/authorize?{urllib.parse.urlencode(params)}"},
                )
                user = self.wait_until(lambda: find("input#username"), "the sign-in form")
                self.wd("POST", f"/session/{sid}/element/{user}/value", {"text": "smoke"})
                self.wd(
                    "POST",
                    f"/session/{sid}/element/{find('input#password')}/value",
                    {"text": "smoke-smoke-smoke"},
                )
                click("form:has(input#password) button[type=submit]")

                consent_btn = f"form:has(input[name=decision][value={decision}]) button[type=submit]"
                if prompt_consent:
                    self.wait_until(lambda: find(consent_btn), "the consent page (after E1, same origin)")
                    click(consent_btn)
                    self.wait_until(lambda: App.callbacks, "the application's callback")
                else:
                    # e1 expects no consent page. Race the callback against
                    # the consent button, whichever comes first -- waiting
                    # for the callback alone would time out if a consent
                    # page appeared instead (nothing clicks it), and
                    # checking for the button only after the callback
                    # arrived could never see it (by then the browser has
                    # already left for the application).
                    outcome = self.wait_until(
                        lambda: "callback" if App.callbacks else ("consent" if find(consent_btn) else None),
                        "the application's callback",
                    )
                    if outcome == "consent":
                        raise Fail("a consent page appeared, so E1 was not the exit that crossed")

                self.wait_until(
                    lambda: url().startswith(self.redirect), "the browser's address on the application"
                )

                callback = App.callbacks[-1]
                if callback.get("state") != state:
                    raise Fail(f"state mismatch: sent {state}, got {callback.get('state')}")
                if decision == "deny":
                    if callback.get("error") != "access_denied" or "code" in callback:
                        raise Fail(f"expected error=access_denied and no code, got {sorted(callback)}")
                    return "error=access_denied, state matches"
                if "code" not in callback:
                    raise Fail(f"no code in the callback: {sorted(callback)}")
                token_req = urllib.request.Request(
                    f"{self.idp_origin}/oauth2/token",
                    data=urllib.parse.urlencode(
                        dict(
                            grant_type="authorization_code",
                            code=callback["code"],
                            redirect_uri=self.redirect,
                            client_id=client_id,
                            code_verifier=verifier,
                        )
                    ).encode(),
                )
                with urllib.request.urlopen(token_req, timeout=10) as tok:
                    if "id_token" not in json.loads(tok.read()):
                        raise Fail("the token response has no id_token")
                return "code exchanged, id_token present"
            except Fail as e:
                try:
                    where = url()
                except Exception:
                    where = "(unknown; the session may already be gone)"
                raise Fail(
                    f"{e}\n"
                    f"  browser address: {where}\n"
                    f"  sui-id log (tail):\n{indent(tail_text(self.idp_log_path))}\n"
                    f"  chromedriver log (tail):\n{indent(tail_text(self.driver_log_path))}"
                ) from None
        finally:
            try:
                self.wd("DELETE", f"/session/{sid}")
            except Fail:
                pass

    # -- RFC 155 F23: the disable-authenticator confirmation is a real
    # native dialog, read and dismissed over WebDriver's alert endpoints
    # -- a property no oneshot/unit test (HTML body content only) can
    # see, since the CSP that blocks it only runs in a real browser ----

    def run_mfa_disable_confirm_case(self, admin_totp_secret: str) -> str:
        args = [
            "--headless=new",
            "--no-first-run",
            f"--user-data-dir={os.path.join(self.work, 'profile-mfa-disable-confirm')}",
        ]
        caps = {
            "capabilities": {
                "alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {"args": args}}
            }
        }
        session = self.wd("POST", "/session", caps)
        sid = session["sessionId"]
        self.report_versions_once(session)

        def find(css: str):
            try:
                found = self.wd("POST", f"/session/{sid}/element", {"using": "css selector", "value": css})
                return next(iter(found.values()))
            except Fail:
                return None

        def click(css: str) -> None:
            element = find(css)
            self.wd("POST", f"/session/{sid}/element/{element}/click", {})

        def value(css: str, text: str) -> None:
            self.wd("POST", f"/session/{sid}/element/{find(css)}/value", {"text": text})

        def url() -> str:
            return self.wd("GET", f"/session/{sid}/url")

        def alert_text():
            try:
                return self.wd("GET", f"/session/{sid}/alert/text")
            except Fail:
                return None

        mfa_url = f"{self.idp_origin}/me/security/mfa"
        disable_button = "form[action='/me/security/mfa/disable'] button[type=submit]"
        try:
            try:
                self.wd("POST", f"/session/{sid}/url", {"url": f"{self.idp_origin}/admin/login"})
                self.wait_until(lambda: find("input#username"), "the login form")
                value("input#username", "admin")
                value("input#password", "admin-admin-admin")
                click("form[action='/admin/login'] button[type=submit]")

                self.wait_until(lambda: find("input#code"), "the MFA challenge")
                value("input#code", totp_code(admin_totp_secret, time.time()))
                click("form[action='/admin/login/mfa'] button[type=submit]")
                # The MFA POST itself may land through more than one
                # redirect hop; wait for the browser to actually leave
                # the challenge page before issuing our own navigation,
                # or it can race the in-flight one and land nowhere
                # useful.
                self.wait_until(
                    lambda: "/admin/login/mfa" not in url(), "navigation away from the MFA challenge"
                )

                # A fresh load of the account page, not whatever sign-in
                # itself landed on, so this exercises a real GET of the
                # page under the real CSP, not leftover DOM state.
                self.wd("POST", f"/session/{sid}/url", {"url": mfa_url})
                self.wait_until(lambda: find(disable_button), "the disable-authenticator form")
                click(disable_button)

                dialog_text = self.wait_until(alert_text, "the confirmation dialog")
                needle = "set up two-factor authentication again"
                if needle not in dialog_text:
                    raise Fail(
                        f"dialog text missing RFC 155 D4's sentence (looked for {needle!r}): {dialog_text!r}"
                    )
                self.wd("POST", f"/session/{sid}/alert/dismiss", {})

                self.wd("POST", f"/session/{sid}/url", {"url": mfa_url})
                self.wait_until(
                    lambda: find(disable_button), "the authenticator still enabled after dismiss"
                )
                return "dialog text matched D4's sentence; dismissed; authenticator still enabled"
            except Fail as e:
                try:
                    where = self.wd("GET", f"/session/{sid}/url")
                except Exception:
                    where = "(unknown; the session may already be gone)"
                raise Fail(
                    f"{e}\n"
                    f"  browser address: {where}\n"
                    f"  sui-id log (tail):\n{indent(tail_text(self.idp_log_path))}\n"
                    f"  chromedriver log (tail):\n{indent(tail_text(self.driver_log_path))}"
                ) from None
        finally:
            try:
                self.wd("DELETE", f"/session/{sid}")
            except Fail:
                pass


def run(bin_path: str, driver_path: str) -> int:
    with tempfile.TemporaryDirectory(prefix="browser-smoke-") as work:
        smoke = Smoke(bin_path, driver_path, work)
        smoke.start()
        try:
            try:
                client_id, admin_totp_secret = smoke.wait_ready()
            except Fail as e:
                print(f"FAIL setup: {e}")
                return 1
            failed = 0
            for name, prompt_consent, decision in CASES:
                try:
                    result = smoke.run_case(name, client_id, prompt_consent, decision)
                    print(f"PASS {name}: {result}")
                except Fail as e:
                    failed += 1
                    print(f"FAIL {name}: {e}")
            try:
                result = smoke.run_mfa_disable_confirm_case(admin_totp_secret)
                print(f"PASS mfa-disable-confirm: {result}")
            except Fail as e:
                failed += 1
                print(f"FAIL mfa-disable-confirm: {e}")
            return 1 if failed else 0
        finally:
            smoke.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="path to the sui-id binary")
    parser.add_argument("--driver", default=None, help="path to chromedriver")
    args = parser.parse_args(argv)
    driver_path = resolve_driver(args.driver, dict(os.environ))
    # Smoke.start() launches sui-id with cwd=the temp work dir, so a
    # relative --bin must be resolved against the invocation directory
    # first, or it resolves against the wrong one instead.
    bin_path = str(Path(args.bin).resolve())
    return run(bin_path, driver_path)


if __name__ == "__main__":
    sys.exit(main())
