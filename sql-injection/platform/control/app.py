#!/usr/bin/env python3
"""Cardinal control plane (P2) — student entry, identity, sessions.

The user-facing front of the platform. For now it does identity only: a student
picks who they are from the predetermined roster, which mints a session with a
VISIBLE session id bound to that student (a student may hold several sessions).
Spawning their lab (P4), routing into it (P3) and grading (P5) layer on next.

Stdlib only, so the control container needs no pip deps. Not an attack target.
"""
import html
import http.cookies
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import store

PORT = int(os.environ.get("CARDINAL_CONTROL_APP_PORT", "8008"))
BIND = os.environ.get("CARDINAL_CONTROL_APP_BIND", "0.0.0.0")
COOKIE = "cardinal_sid"

STYLE = """
:root{--bg:#f8f9f9;--card:#fff;--border:#e3e6e8;--border2:#d6d9dc;--ink:#232629;
  --muted:#6a737c;--link:#0a95ff;--link2:#0074cc;--orange:#f48225}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:14px/1.5 -apple-system,"Segoe UI",Arial,"Helvetica Neue",sans-serif}
.topbar{position:sticky;top:0;height:50px;display:flex;align-items:center;gap:10px;background:#fff;
  border-top:3px solid var(--orange);border-bottom:1px solid var(--border);padding:0 16px;
  box-shadow:0 1px 3px rgba(0,0,0,.06)}
.brand{font-weight:600;font-size:18px;color:#222}.brand b{color:var(--orange)}
.topbar .tool{color:var(--muted);font-size:13px}.topbar .right{margin-left:auto;font-size:13px}
.wrap{max-width:680px;margin:0 auto;padding:26px 20px}
.card{background:var(--card);border:1px solid var(--border);border-radius:6px;padding:20px 22px;margin-bottom:16px}
h1{font-size:22px;font-weight:400;margin:0 0 4px}
h2{font-size:15px;font-weight:600;margin:0 0 12px}
.sub{color:var(--muted);font-size:13px;margin:0 0 16px}
.people{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.person{display:flex;align-items:center;gap:10px;border:1px solid var(--border2);border-radius:6px;
  padding:10px 12px;background:#fff;cursor:pointer;font:inherit;text-align:left;width:100%}
.person:hover{border-color:var(--link);background:#f6fbff}
.avatar{display:inline-grid;place-items:center;border-radius:5px;color:#fff;font-weight:600;
  width:30px;height:30px;font-size:12px;background:var(--orange)}
.sid{font:16px Consolas,Monaco,monospace;background:#fff4e5;color:#b45f06;border:1px solid #f0d58a;
  border-radius:5px;padding:4px 10px;display:inline-block}
.btn{display:inline-block;background:var(--link);color:#fff;border:1px solid var(--link2);
  border-radius:4px;padding:8px 13px;font-size:14px;cursor:pointer;text-decoration:none}
.btn:hover{background:var(--link2)}
.btn.ghost{background:#e1ecf4;color:#39739d;border-color:#7aa7c7}
a{color:var(--link2);text-decoration:none} .muted{color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:6px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-weight:600;font-size:12px}
code{font:12px Consolas,Monaco,monospace;background:#f6f6f6;padding:1px 5px;border-radius:3px}
"""


def _page(title, body, right=""):
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s — Cardinal</title><style>%s</style></head><body>"
            "<header class=topbar><span class=brand>Cardinal <b>Labs</b></span>"
            "<span class=tool>· lab platform</span><span class=right>%s</span></header>"
            "<div class=wrap>%s</div></body></html>" % (html.escape(title), STYLE, right, body))


def _initials(name):
    parts = [p for p in name.split() if p]
    return (parts[0][0] + (parts[-1][0] if len(parts) > 1 else "")).upper() if parts else "?"


def select_page():
    cards = []
    for s in store.list_students():
        cards.append(
            "<form method=post action=/join style=margin:0>"
            "<input type=hidden name=student value='%s'>"
            "<button class=person type=submit>"
            "<span class=avatar>%s</span><span>%s<br><span class='muted' style=font-size:12px>%s</span></span>"
            "</button></form>" % (html.escape(s["id"]), html.escape(_initials(s["display_name"])),
                                  html.escape(s["display_name"]), html.escape(s["id"])))
    body = ("<div class=card><h1>Choose your identity</h1>"
            "<p class=sub>Pick your student profile to start. This creates a session bound to you; "
            "you can open more than one. (Credentialed sign-in comes later.)</p>"
            "<div class=people>%s</div></div>" % "".join(cards))
    return _page("Choose identity", body)


def me_page(sess):
    others = store.sessions_for_student(sess["student_id"])
    rows = "".join(
        "<tr><td><code>%s</code>%s</td><td class=muted>created %s</td></tr>" % (
            html.escape(o["sid"]), " <span class=muted>(this one)</span>" if o["sid"] == sess["sid"] else "",
            _ago(o["created_at"])) for o in others)
    body = ("<div class=card><h1>You are %s</h1>"
            "<p class=sub>Your session id — it ties every action you take to you:</p>"
            "<p><span class=sid>%s</span></p>"
            "<p class=muted style=font-size:13px>Next: spawn your private randomized lab from here "
            "(coming in the next milestone). Your lab's actions will be logged under this session.</p>"
            "<p style=margin-top:14px><a class='btn ghost' href=/logout>Switch identity</a></p></div>"
            "<div class=card><h2>Your sessions (%d)</h2><table>"
            "<thead><tr><th>session id</th><th></th></tr></thead><tbody>%s</tbody></table></div>"
            % (html.escape(sess["display_name"]), html.escape(sess["sid"]), len(others), rows))
    return _page("Your session", body,
                 right="%s · <a href=/logout>switch</a>" % html.escape(sess["display_name"]))


def _ago(ts):
    import time
    d = max(0, int(time.time()) - int(ts))
    if d < 60:
        return "%ds ago" % d
    if d < 3600:
        return "%dm ago" % (d // 60)
    return "%dh ago" % (d // 3600)


class Handler(BaseHTTPRequestHandler):
    server_version = "cardinal-control"

    def _sid(self):
        raw = self.headers.get("Cookie", "")
        try:
            return http.cookies.SimpleCookie(raw).get(COOKIE).value
        except Exception:
            return None

    def _send(self, code, body, ctype="text/html; charset=utf-8", cookie=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, to, cookie=None):
        self.send_response(302)
        self.send_header("Location", to)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/healthz":
            return self._send(200, "ok\n", "text/plain; charset=utf-8")
        if path == "/logout":
            sid = self._sid()
            if sid:
                store.end_session(sid)
            return self._redirect("/", cookie="%s=; Max-Age=0; Path=/; SameSite=Lax" % COOKIE)
        sess = store.get_session(self._sid())
        if path == "/me":
            return self._send(200, me_page(sess)) if sess else self._redirect("/")
        if path == "/":
            return self._redirect("/me") if sess else self._send(200, select_page())
        return self._send(404, "not found\n", "text/plain; charset=utf-8")

    def do_POST(self):
        if self.path.split("?")[0] != "/join":
            return self._send(404, "not found\n", "text/plain; charset=utf-8")
        n = int(self.headers.get("Content-Length", "0") or "0")
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")) if n else {}
        student_id = (form.get("student", [""])[0]).strip()
        if not store.get_student(student_id):
            return self._send(400, _page("Unknown", "<div class=card>Unknown student.</div>"))
        sid = store.create_session(student_id)
        self._redirect("/me", cookie="%s=%s; Path=/; HttpOnly; SameSite=Lax" % (COOKIE, sid))

    def log_message(self, fmt, *args):
        sys.stderr.write("[control] %s - %s\n" % (self.address_string(), fmt % args))


def main():
    store.init()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    sys.stderr.write("[control] lab platform on %s:%d  (%d students seeded)\n"
                     % (BIND, PORT, len(store.list_students())))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
