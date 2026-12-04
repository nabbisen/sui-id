"""Measure CSP form-action against redirect chains in a real Chromium.

Throwaway measurement tool for RFC 153 (2026-12-04). Not a test, not run by CI.
Run:  python3 -I csp-form-action-probe-2026-12-04.py PROFILE_DIR
Servers: A = the provider (127.0.0.1:18121), B = the application (127.0.0.1:18122,
and [::1]:18122), C = the application's other origin (127.0.0.1:18123).
A case "reaches" a server when that server receives the navigation.
"""
import http.server, socket, subprocess, sys, threading, time, urllib.parse

A, B, C = 18121, 18122, 18123
PROFILE = sys.argv[1]
POL = "default-src 'self'; script-src 'self'; form-action 'self'"
POL_NO_FA = "default-src 'self'; script-src 'self'"
hits = {"B": [], "C": []}
hist = []

B_LANDED = f"http://127.0.0.1:{B}/landed"
B_ONWARD = f"http://127.0.0.1:{B}/onward"
V6_LANDED = f"http://[::1]:{B}/landed"

# case: (form-page policy, POST behaviour, final target, 303s carry CSP)
CASES = {
    "01 'self'; POST 303 -> app": (POL, "303app", B_LANDED, True),
    "02 'self'; POST 303 -> own /authorize 303 -> app": (POL, "303self", B_LANDED, True),
    "02b same, the 303 responses carry no CSP": (POL, "303self", B_LANDED, False),
    "03 'self' + app origin; shape 02": (POL + f" http://127.0.0.1:{B}", "303self", B_LANDED, True),
    "04 no form-action; shape 02": (POL_NO_FA, "303self", B_LANDED, True),
    "05 'self'; POST 200 meta refresh (head) -> app": (POL, "meta_head_direct", B_LANDED, True),
    "06 'self'; POST 200 script location -> app": (POL, "js_direct", B_LANDED, True),
    "07 'self'; POST 200 meta (head) -> own /authorize 303 -> app": (POL, "meta_head", B_LANDED, True),
    "08 'self' + http://[::1]:port; POST 303 -> [::1] app": (POL + f" http://[::1]:{B}", "303app", V6_LANDED, True),
    "09 'self' + app origin; shape 02, app callback 302 -> other origin": (POL + f" http://127.0.0.1:{B}", "303self", B_ONWARD, True),
    "10 'self'; POST 303 -> own GET continue (meta) -> /authorize -> app -> onward": (POL, "prg", B_ONWARD, True),
    "11 'self'; POST 200 meta inside <body> -> /authorize -> app": (POL, "meta_body", B_LANDED, True),
    "12 'self'; POST 200 Refresh header -> /authorize -> app": (POL, "refresh_header", B_LANDED, True),
    "13 'self'; POST 200 meta (head) -> own /authorize -> app -> onward": (POL, "meta_head", B_ONWARD, True),
}
current = {}


def page(handler, code, body=b"", headers=(), ctype="text/html"):
    handler.send_response(code)
    for k, v in headers:
        handler.send_header(k, v)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def csp(self):
        return [("Content-Security-Policy", POL)] if current["hop_csp"] else []

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/form":
            body = '<!doctype html><html><head><title>f</title></head><body><form id=f method=post action="/submit"></form><script src="/auto.js"></script></body></html>'
            page(self, 200, body.encode(), [("Content-Security-Policy", current["pol"])])
        elif u.path == "/auto.js":
            page(self, 200, b'document.getElementById("f").submit();', ctype="application/javascript")
        elif u.path == "/nav.js":
            page(self, 200, f'location.replace({current["target"]!r});'.encode(), ctype="application/javascript")
        elif u.path == "/authorize":
            page(self, 303, headers=[("Location", current["target"])] + self.csp())
        elif u.path == "/continue":
            body = '<!doctype html><html><head><meta http-equiv="refresh" content="0;url=/authorize"><title>c</title></head><body><a href="/authorize">Continue</a></body></html>'
            page(self, 200, body.encode(), [("Content-Security-Policy", POL)])
        else:
            page(self, 404)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        mode, h = current["mode"], [("Content-Security-Policy", POL), ("Cache-Control", "no-store")]
        if mode == "303app":
            return page(self, 303, headers=[("Location", current["target"])] + self.csp())
        if mode == "303self":
            return page(self, 303, headers=[("Location", "/authorize")] + self.csp())
        if mode == "prg":
            return page(self, 303, headers=[("Location", "/continue")] + self.csp())
        if mode == "meta_head_direct":
            t = current["target"]
            body = f'<!doctype html><html><head><meta http-equiv="refresh" content="0;url={t}"><title>c</title></head><body><a href="{t}">Continue</a></body></html>'
        elif mode == "js_direct":
            body = '<!doctype html><html><head><title>c</title></head><body><script src="/nav.js"></script></body></html>'
        elif mode == "meta_head":
            body = '<!doctype html><html><head><meta http-equiv="refresh" content="0;url=/authorize"><title>c</title></head><body><a href="/authorize">Continue</a></body></html>'
        elif mode == "meta_body":
            body = '<!doctype html><html><head><title>c</title></head><body><main><meta http-equiv="refresh" content="0;url=/authorize"><a href="/authorize">Continue</a></main></body></html>'
        elif mode == "refresh_header":
            body = '<!doctype html><html><head><title>c</title></head><body><a href="/authorize">Continue</a></body></html>'
            h.append(("Refresh", "0;url=/authorize"))
        page(self, 200, body.encode(), h)


def app(name):
    class App(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            if u.path == "/len":
                hist.append(dict(urllib.parse.parse_qsl(u.query))["n"])
                return page(self, 200)
            if u.path == "/r.js":
                return page(self, 200, b'fetch("/len?n="+history.length);', ctype="application/javascript")
            hits[name].append(u.path)
            if u.path == "/onward":
                return page(self, 302, headers=[("Location", f"http://127.0.0.1:{C}/app")])
            page(self, 200, b'<!doctype html><body>LANDED<script src="/r.js"></script>')

    return App


class V6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


servers = [
    http.server.ThreadingHTTPServer(("127.0.0.1", A), Provider),
    http.server.ThreadingHTTPServer(("127.0.0.1", B), app("B")),
    V6(("::1", B), app("B")),
    http.server.ThreadingHTTPServer(("127.0.0.1", C), app("C")),
]
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()

print(subprocess.run(["chromium", "--version"], capture_output=True, text=True).stdout.strip())
for name, (pol, mode, target, hop_csp) in CASES.items():
    current.update(pol=pol, mode=mode, target=target, hop_csp=hop_csp)
    hits["B"].clear(); hits["C"].clear(); hist.clear()
    pr = subprocess.Popen(
        ["nice", "-n", "19", "chromium", "--headless", "--disable-gpu", "--no-first-run",
         f"--user-data-dir={PROFILE}", "--enable-logging=stderr", "--v=0",
         "--remote-debugging-port=0", f"http://127.0.0.1:{A}/form"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(8)
    pr.kill()
    err = pr.communicate()[1]
    onward = "onward" in target
    reached = bool(hits["C"]) if onward else bool(hits["B"])
    extra = f"; app callback reached: {bool(hits['B'])}" if onward else ""
    invalid = "; source dropped as invalid" if "invalid source" in err else ""
    print(f"{name}\n    reached final: {reached}{extra}; form-action violation logged: {'form-action' in err}"
          f"{invalid}; history.length there: {hist[-1] if hist else '-'}")
