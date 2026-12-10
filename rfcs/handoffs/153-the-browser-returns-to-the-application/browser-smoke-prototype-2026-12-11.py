"""Prototype of the browser smoke job (RFC 153 §8), measured 2026-12-11. Not a test, not run by CI.

Stdlib only. Drives chromedriver over W3C WebDriver (plain HTTP + JSON).
Usage: python3 -I browser_smoke.py SUI_ID_BIN CHROMEDRIVER WORKDIR
Each case runs in a fresh browser profile, so each is a first sign-in.
  e1  sign-in, no consent screen (the dev client's policy is None): RFC 153 exit E1
  e6  prompt=consent, approve: E1 lands on sui-id's own consent page, E6 crosses
  e5  prompt=consent, deny: E5 crosses with error=access_denied
"""
import base64, hashlib, http.server, json, os, secrets, socket, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request

BIN, DRIVER, WORK = sys.argv[1], sys.argv[2], sys.argv[3]
DEADLINE = 30.0


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


IDP, APP, WD = free_port(), free_port(), free_port()
IDP_ORIGIN, APP_ORIGIN = f"http://127.0.0.1:{IDP}", f"http://127.0.0.1:{APP}"
REDIRECT = f"{APP_ORIGIN}/callback"
callbacks = []


class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/callback":
            callbacks.append(dict(urllib.parse.parse_qsl(u.query)))
        body = b"<!doctype html><title>app</title><p>landed"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Fail(Exception):
    pass


def wait_until(pred, what):
    end = time.monotonic() + DEADLINE
    while time.monotonic() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.1)
    raise Fail(f"timed out after {DEADLINE:.0f}s waiting for {what}")


def http_ok(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


def wd(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{WD}{path}", data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())["value"]


def run_case(name, cid, prompt_consent, decision):
    callbacks.clear()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    params = dict(response_type="code", client_id=cid, redirect_uri=REDIRECT, scope="openid", state=state,
                  nonce=nonce, code_challenge=challenge, code_challenge_method="S256")
    if prompt_consent:
        params["prompt"] = "consent"
    caps = {"capabilities": {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {
        "args": ["--headless=new", "--no-first-run", f"--user-data-dir={os.path.join(WORK, 'profile-' + name)}"]}}}}
    sid = wd("POST", "/session", caps)["sessionId"]

    def find(css):
        try:
            return next(iter(wd("POST", f"/session/{sid}/element", {"using": "css selector", "value": css}).values()))
        except urllib.error.HTTPError:
            return None

    def url():
        return wd("GET", f"/session/{sid}/url")

    def click(css):
        wd("POST", f"/session/{sid}/element/{find(css)}/click", {})

    try:
        wd("POST", f"/session/{sid}/url", {"url": f"{IDP_ORIGIN}/oauth2/authorize?{urllib.parse.urlencode(params)}"})
        user = wait_until(lambda: find("input#username"), "the sign-in form")
        wd("POST", f"/session/{sid}/element/{user}/value", {"text": "smoke"})
        wd("POST", f"/session/{sid}/element/{find('input#password')}/value", {"text": "smoke-smoke-smoke"})
        click("form:has(input#password) button[type=submit]")
        consent_btn = f"form:has(input[name=decision][value={decision}]) button[type=submit]"
        if prompt_consent:
            wait_until(lambda: find(consent_btn), "the consent page (after E1, same origin)")
            click(consent_btn)
        try:
            wait_until(lambda: callbacks, "the application's callback")
        except Fail as e:
            raise Fail(f"{e}; the browser stopped at {url()}") from None
        if not prompt_consent and find(consent_btn):
            raise Fail("a consent page appeared, so E1 was not the exit that crossed")
        wait_until(lambda: url().startswith(REDIRECT), "the browser's address on the application")
        cb = callbacks[-1]
        if cb.get("state") != state:
            raise Fail(f"state mismatch: sent {state}, got {cb.get('state')}")
        if decision == "deny":
            if cb.get("error") != "access_denied" or "code" in cb:
                raise Fail(f"expected error=access_denied and no code, got {sorted(cb)}")
            return "error=access_denied, state matches"
        if "code" not in cb:
            raise Fail(f"no code in the callback: {sorted(cb)}")
        tok = urllib.request.urlopen(urllib.request.Request(f"{IDP_ORIGIN}/oauth2/token", data=urllib.parse.urlencode(
            dict(grant_type="authorization_code", code=cb["code"], redirect_uri=REDIRECT, client_id=cid,
                 code_verifier=verifier)).encode()), timeout=10)
        if "id_token" not in json.loads(tok.read()):
            raise Fail("the token response has no id_token")
        return "code exchanged, id_token present"
    finally:
        wd("DELETE", f"/session/{sid}")


seed = os.path.join(WORK, "seed.toml")
with open(seed, "w") as f:
    f.write(f'''[admin]
username = "admin"
password = "admin-admin-admin"

[[user]]
username = "smoke"
password = "smoke-smoke-smoke"

[[client]]
name = "Smoke application"
redirect_uris = ["{REDIRECT}"]
public = true
allowed_scopes = "openid"
''')

app_srv = http.server.ThreadingHTTPServer(("127.0.0.1", APP), App)
threading.Thread(target=app_srv.serve_forever, daemon=True).start()
idp_log = open(os.path.join(WORK, "sui-id.log"), "w+")
idp = subprocess.Popen([BIN, "dev", "--bind", f"127.0.0.1:{IDP}", "--seed", seed],
                       stdout=idp_log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=WORK)
drv = subprocess.Popen([DRIVER, f"--port={WD}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
failed = 0
try:
    wait_until(lambda: http_ok(f"{IDP_ORIGIN}/.well-known/openid-configuration"), "sui-id discovery")

    def client_id():
        idp_log.seek(0)
        for line in idp_log.read().splitlines():
            parts = line.split("\t")
            if parts[0] == "client" and len(parts) >= 3:
                return parts[2]
    cid = wait_until(client_id, "the seed summary's client line")
    wait_until(lambda: http_ok(f"http://127.0.0.1:{WD}/status"), "chromedriver")
    print("chromedriver:", wd("GET", "/status").get("build", {}).get("version"), file=sys.stderr)
    for name, pc, dec in (("e1", False, "approve"), ("e6", True, "approve"), ("e5", True, "deny")):
        try:
            print(f"PASS {name}: {run_case(name, cid, pc, dec)}")
        except Fail as e:
            failed += 1
            print(f"FAIL {name}: {e}")
finally:
    drv.terminate(); idp.terminate()
    drv.wait(10); idp.wait(10)
    app_srv.shutdown()
sys.exit(1 if failed else 0)
