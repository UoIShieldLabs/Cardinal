#!/usr/bin/env python3
"""Cardinal control plane (P2+P3+P4) — entry, identity, lab spawn, and the router.

The single user-facing surface. Console routes live under /_platform/*; everything
else is reverse-proxied into the signed-in student's lab, with trusted identity
headers (X-Cardinal-Student / X-Cardinal-Session) injected on every request. The
lab is reachable only through this proxy, so a student cannot forge who they are --
that is what makes the logs-first attribution trustworthy. Picking an identity mints
a session; starting spawns (or reuses) that student's private randomized lab.

Stdlib only.
"""
import hmac
import html
import http.cookies
import json
import os
import secrets
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_PLATFORM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # platform/
sys.path.insert(0, _PLATFORM)
sys.path.insert(0, os.path.join(os.path.dirname(_PLATFORM), "randomizer"))  # randomizer/
import orchestrator  # noqa: E402
import store  # noqa: E402
import grade  # noqa: E402

PORT = int(os.environ.get("CARDINAL_CONTROL_APP_PORT", "8008"))
BIND = os.environ.get("CARDINAL_CONTROL_APP_BIND", "0.0.0.0")
COOKIE = "cardinal_sid"
PLAT = "/_platform"
ADMIN_COOKIE = "cardinal_admin"
ADMIN_TOKEN = os.environ.get("CARDINAL_ADMIN_TOKEN") or secrets.token_urlsafe(18)
_ADMIN_MINTED = "CARDINAL_ADMIN_TOKEN" not in os.environ

# Relay proxied responses faithfully, including the forum's own 3xx redirects.
_OPENER = urllib.request.build_opener(type("_NR", (urllib.request.HTTPRedirectHandler,),
                                           {"redirect_request": lambda *a, **k: None})())
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
        "te", "trailers", "transfer-encoding", "upgrade"}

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
.wrap.wide{max-width:1000px}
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
  border-radius:4px;padding:9px 14px;font-size:14px;cursor:pointer;text-decoration:none}
.btn:hover{background:var(--link2)} .btn.lg{font-size:15px;padding:11px 18px}
.btn.ghost{background:#e1ecf4;color:#39739d;border-color:#7aa7c7}
a{color:var(--link2);text-decoration:none} .muted{color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:6px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-weight:600;font-size:12px}
code{font:12px Consolas,Monaco,monospace;background:#f6f6f6;padding:1px 5px;border-radius:3px}
input[type=text],input:not([type]){width:100%;padding:8px 10px;border:1px solid var(--border2);border-radius:4px;font-size:14px}
.pill{display:inline-block;border-radius:4px;padding:1px 7px;font-size:11px}
.pill.easy{background:#e6f3e6;color:#3c763d}.pill.medium{background:#fff4e5;color:#b45f06}
.pill.hard{background:#fdf2f2;color:#9b2c2c}
/* step-by-step trail */
.trail{margin-top:8px}
.step{padding:9px 12px;border:1px solid var(--border);border-radius:6px;margin-bottom:8px;background:#fff}
.step.evi{border-color:#f0d58a;background:#fffaf3;border-left:3px solid var(--orange)}
.step-head{display:flex;align-items:center;gap:8px;font-size:13px}
.step-n{color:var(--muted);font-weight:600}
.step-req{font:12px Consolas,Monaco,monospace;color:#3b4045}
.step-status{color:var(--muted);font-size:12px}
.evi-tag{margin-left:auto;background:var(--orange);color:#fff;font-size:11px;border-radius:3px;padding:1px 7px}
.step-payload{margin-top:6px;font:12px Consolas,Monaco,monospace;color:#8a3b2f;word-break:break-all}
.step-payload .k{color:var(--muted)}
.step-sql{margin:6px 0 0;background:#f6f8fa;border:1px solid #e3e6e8;border-radius:5px;padding:8px 10px;overflow:auto}
.step-sql code{font:12px/1.5 Consolas,Monaco,monospace;color:#23313a;white-space:pre-wrap;word-break:break-word}
"""


def _page(title, body, right="", wide=False):
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s — Cardinal Labs</title><style>%s</style></head><body>"
            "<header class=topbar><span class=brand>Cardinal <b>Labs</b></span>"
            "<span class=tool>· lab platform</span><span class=right>%s</span></header>"
            "<div class='wrap%s'>%s</div></body></html>"
            % (html.escape(title), STYLE, right, " wide" if wide else "", body))


def _initials(name):
    parts = [p for p in name.split() if p]
    return (parts[0][0] + (parts[-1][0] if len(parts) > 1 else "")).upper() if parts else "?"


def select_page():
    cards = []
    for s in store.list_students():
        cards.append(
            "<form method=post action=%s/join style=margin:0>"
            "<input type=hidden name=student value='%s'>"
            "<button class=person type=submit>"
            "<span class=avatar>%s</span><span>%s<br><span class='muted' style=font-size:12px>%s</span></span>"
            "</button></form>" % (PLAT, html.escape(s["id"]), html.escape(_initials(s["display_name"])),
                                  html.escape(s["display_name"]), html.escape(s["id"])))
    body = ("<div class=card><h1>Choose your identity</h1>"
            "<p class=sub>Pick your student profile to start. This mints a session bound to you; "
            "you can open more than one. (Credentialed sign-in comes later.)</p>"
            "<div class=people>%s</div></div>" % "".join(cards))
    return _page("Choose identity", body)


def me_page(sess, note=""):
    lab = store.get_lab_for_student(sess["student_id"])
    others = store.sessions_for_student(sess["student_id"])
    if lab:
        labhtml = ("<p class=sub>Your private lab is running (seed <code>%s</code>).</p>"
                   "<p><a class='btn lg' href=/>Open your lab &rarr;</a> "
                   "<a class='btn ghost lg' href=%s/submit>Submit &amp; finish</a></p>"
                   % (html.escape(str(lab["seed"])), PLAT))
    else:
        labhtml = ("<p class=sub>You don't have a lab yet. Spawning builds your own randomized "
                   "instance (takes up to a minute).</p>"
                   "<form method=post action=%s/lab/start><button class='btn lg' type=submit>"
                   "Spawn my lab</button></form>" % PLAT)
    note_html = ("<p class=muted style='font-size:13px'>%s</p>" % html.escape(note)) if note else ""
    rows = "".join(
        "<tr><td><code>%s</code>%s</td><td class=muted>created %s</td></tr>" % (
            html.escape(o["sid"]), " <span class=muted>(this one)</span>" if o["sid"] == sess["sid"] else "",
            _ago(o["created_at"])) for o in others)
    body = ("<div class=card><h1>You are %s</h1>"
            "<p class=sub>Your session id — it ties every action in your lab to you:</p>"
            "<p><span class=sid>%s</span></p>%s%s"
            "<p style=margin-top:14px><a class='btn ghost' href=%s/logout>Switch identity</a></p></div>"
            "<div class=card><h2>Your sessions (%d)</h2><table>"
            "<thead><tr><th>session id</th><th></th></tr></thead><tbody>%s</tbody></table></div>"
            % (html.escape(sess["display_name"]), html.escape(sess["sid"]), note_html, labhtml,
               PLAT, len(others), rows))
    return _page("Your session", body,
                 right="%s · <a href=%s/logout>switch</a>" % (html.escape(sess["display_name"]), PLAT))


def _ago(ts):
    d = max(0, int(time.time()) - int(ts))
    return "%ds ago" % d if d < 60 else ("%dm ago" % (d // 60) if d < 3600 else "%dh ago" % (d // 3600))


def submit_page(sess):
    fields = []
    for t in grade.TARGETS:
        fields.append(
            "<div style=margin-bottom:12px><label style='font-weight:600;font-size:13px'>%s "
            "<span class='pill %s'>%s</span></label>"
            "<input name='%s' autocomplete=off placeholder='paste what you recovered (blank if none)'></div>"
            % (html.escape(grade.TARGET_LABEL[t]), grade.DIFFICULTY[t], grade.DIFFICULTY[t], t))
    body = ("<div class=card><h1>Submit your findings</h1>"
            "<p class=sub>Enter the secrets you recovered. Submitting <b>snapshots your action log, "
            "grades it, and ends your lab</b> — you won't be able to attack further.</p>"
            "<form method=post action=%s/submit>%s"
            "<button class='btn lg' type=submit>Submit &amp; finish</button> "
            "<a class='btn ghost' href=%s/>Cancel</a></form></div>" % (PLAT, "".join(fields), PLAT))
    return _page("Submit", body, right=html.escape(sess["display_name"]))


_VERDICT = {"verified-in-band": ("verified · in-band", "#3c763d"),
            "verified-blind": ("verified · blind", "#3c763d"),
            "unverified": ("UNVERIFIED — no supporting steps", "#8a6d00"),
            "unattributed": ("unattributed", "#8a6d00")}


def report_page(sess, verdicts):
    rows = []
    for t in grade.TARGETS:
        r = verdicts.get(t)
        if not r:
            continue
        label, color = _VERDICT.get(r["verdict"], (r["verdict"], "#8a6d00"))
        verdict_html = ("<span style='color:%s;font-weight:600'>%s</span>" % (color, html.escape(label))
                        if r["correct"] else "<span class=muted>—</span>")
        rows.append("<tr><td>%s</td><td><span class='pill %s'>%s</span></td><td>%s</td><td>%s</td>"
                    "<td>%s</td></tr>" % (
                        html.escape(grade.TARGET_LABEL[t]), r["difficulty"], r["difficulty"],
                        "&#10003; correct" if r["correct"] else "&#10007; wrong", verdict_html,
                        ("%.1fs · %d steps" % (r["elapsed_s"], len(r["steps"]))) if r["correct"] else "—"))
    inner = ("".join(rows) or "<tr><td colspan=5 class=muted>No values submitted.</td></tr>")
    body = ("<div class=card><h1>Submitted — lab closed</h1>"
            "<p class=sub>Your action log was snapshotted and graded; your lab has been torn down. "
            "The instructor sees your verdicts and your step-by-step trail.</p>"
            "<table><thead><tr><th>target</th><th>difficulty</th><th></th><th>verdict</th>"
            "<th>time · steps</th></tr></thead><tbody>%s</tbody></table>"
            "<p style=margin-top:14px><a class='btn ghost' href=%s/>Back</a></p></div>" % (inner, PLAT))
    return _page("Submitted", body, right=html.escape(sess["display_name"]))


def admin_login_page(err=""):
    e = "<p style='color:#9b2c2c;font-size:13px'>%s</p>" % html.escape(err) if err else ""
    body = ("<div class=card><h1>Instructor console</h1><p class=sub>Enter the admin token.</p>"
            "<form method=post action=%s/admin/login><input name=token type=password "
            "placeholder='admin token' autofocus>"
            "<p style=margin-top:12px><button class=btn type=submit>Enter</button></p></form>%s</div>"
            % (PLAT, e))
    return _page("Console", body)


def _fmt_payload(p):
    """Flatten {"q": ["val"]} -> 'q = val  ·  id = ...' for readable display."""
    parts = []
    for k, v in (p or {}).items():
        val = v[0] if isinstance(v, list) and v else v
        parts.append("<span class=k>%s =</span> %s" % (html.escape(str(k)), html.escape(str(val))))
    return "  &middot;  ".join(parts)


def _trail_table(steps, evidence):
    ev = set(evidence or [])
    if not steps:
        return "<p class=muted>No attributed actions on this instance.</p>"
    out = []
    for i, s in enumerate(steps, 1):
        hit = s.get("ts") in ev
        payload = _fmt_payload(s.get("payload"))
        sql = (s.get("sql") or "").strip()
        head = ("<div class=step-head><span class=step-n>#%d</span>"
                "<span class=step-req>%s %s</span>"
                "<span class=step-status>&rarr; %s</span>%s</div>" % (
                    i, html.escape(s.get("method") or ""),
                    html.escape((s.get("path") or "").split("?")[0]),
                    html.escape(str(s.get("status") or "")),
                    "<span class=evi-tag>&#9733; extracted here</span>" if hit else ""))
        pay = ("<div class=step-payload>%s</div>" % payload) if payload else ""
        sqlb = ("<pre class=step-sql><code>%s</code></pre>"
                % html.escape(sql[:1000])) if sql else ""
        out.append("<div class='step%s'>%s%s%s</div>"
                   % (" evi" if hit else "", head, pay, sqlb))
    return "<div class=trail>%s</div>" % "".join(out)


def admin_dashboard():
    students = store.list_students()
    labs = {l["student_id"]: l for l in store.list_labs()}
    by_student = {}
    for s in store.all_submissions():
        by_student.setdefault(s["student_id"], []).append(s)
    rrows = []
    for st in students:
        sid = st["id"]
        sess = store.sessions_for_student(sid)
        lab = labs.get(sid)
        ssubs = by_student.get(sid, [])
        labcell = ("running <code>%s</code>" % html.escape(str(lab["seed"]))) if lab else "<span class=muted>—</span>"
        vsum = "—"
        if ssubs:
            parts = ["%s %s" % ("&#10003;" if r["verdict"].startswith("verified") else "&#9888;",
                                html.escape(t)) for t, r in ssubs[0]["verdicts"].items() if r.get("correct")]
            vsum = ", ".join(parts) or "—"
        rrows.append("<tr><td><a href=%s/admin/student/%s>%s</a></td><td>%d</td><td>%s</td>"
                     "<td>%d</td><td>%s</td></tr>" % (PLAT, html.escape(sid),
                     html.escape(st["display_name"]), len(sess), labcell, len(ssubs), vsum))
    lrows = ["<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td>"
             "<td><form method=post action=%s/admin/teardown style=margin:0>"
             "<input type=hidden name=lab_id value='%s'>"
             "<button class='btn ghost' type=submit>Teardown</button></form></td></tr>"
             % (html.escape(sid), html.escape(lab["lab_id"]), html.escape(str(lab["seed"])),
                _ago(lab["created_at"]), PLAT, html.escape(lab["lab_id"]))
             for sid, lab in labs.items()]
    lrows_html = "".join(lrows) or "<tr><td colspan=5 class=muted>No running labs.</td></tr>"
    body = ("<div class=card><h1>Instructor console</h1>"
            "<p class=sub>Who signed up, who's live, who submitted. "
            "<a href=%s/admin/logout>sign out</a></p>"
            "<table><thead><tr><th>student</th><th>sessions</th><th>lab</th><th>submissions</th>"
            "<th>latest</th></tr></thead><tbody>%s</tbody></table></div>"
            "<div class=card><h2>Running labs</h2><table><thead><tr><th>student</th><th>lab</th>"
            "<th>seed</th><th>age</th><th></th></tr></thead><tbody>%s</tbody></table></div>"
            % (PLAT, "".join(rrows), lrows_html))
    return _page("Console", body, right="instructor", wide=True)


def admin_student_page(student_id):
    st = store.get_student(student_id)
    if not st:
        return _page("Not found", "<div class=card>No such student.</div>")
    sess = store.sessions_for_student(student_id)
    subs = store.submissions_for_student(student_id)
    sess_rows = "".join("<tr><td><code>%s</code></td><td class=muted>created %s</td></tr>"
                        % (html.escape(s["sid"]), _ago(s["created_at"])) for s in sess) \
        or "<tr><td colspan=2 class=muted>none</td></tr>"
    blocks = []
    for sub in subs:
        vblocks = []
        for t, r in sub["verdicts"].items():
            if r.get("correct"):
                label, color = _VERDICT.get(r["verdict"], (r["verdict"], "#8a6d00"))
            else:
                label, color = "incorrect value", "#9b2c2c"
            vblocks.append("<h3 style='margin:14px 0 4px'>%s <span class='pill %s'>%s</span> &mdash; "
                           "<span style='color:%s'>%s</span> <span class=muted style=font-size:12px>%s</span></h3>%s"
                           % (html.escape(grade.TARGET_LABEL.get(t, t)), r.get("difficulty", ""),
                              r.get("difficulty", ""), color, html.escape(label),
                              ("%.1fs" % r["elapsed_s"]) if r.get("correct") else "",
                              _trail_table(r.get("steps", []), r.get("evidence", []))))
        blocks.append("<div class=card><h2>Submission %s</h2>"
                      "<p class=muted style=font-size:12px>seed %s · %s · snapshot <code>%s</code></p>%s</div>"
                      % (html.escape(sub["sub_id"]), html.escape(str(sub["seed"])), _ago(sub["submitted_at"]),
                         html.escape(sub.get("snapshot_path") or ""),
                         "".join(vblocks) or "<p class=muted>No values submitted.</p>"))
    body = ("<div class=card><h1>%s</h1><p class=sub><a href=%s/admin>&larr; console</a></p>"
            "<h2>Sessions (%d)</h2><table><tbody>%s</tbody></table></div>%s"
            % (html.escape(st["display_name"]), PLAT, len(sess), sess_rows,
               "".join(blocks) or "<div class=card><p class=muted>No submissions yet.</p></div>"))
    return _page(st["display_name"], body, right="instructor", wide=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "cardinal-control"
    protocol_version = "HTTP/1.1"

    def handle(self):
        # Browsers hold keep-alive connections open and reset them when idle/closed;
        # that surfaces as a benign ConnectionResetError/BrokenPipeError while reading
        # or writing. Swallow it instead of dumping a traceback per reset.
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _sid(self):
        try:
            return http.cookies.SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE).value
        except Exception:
            return None

    def _send(self, code, body, ctype="text/html; charset=utf-8", cookie=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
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

    # --- the reverse proxy into a student's lab ---
    def _proxy(self, sess):
        lab = store.get_lab_for_student(sess["student_id"])
        if not lab:
            return self._redirect(PLAT + "/")
        target = lab["url"] + self.path
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else None
        fwd = {}
        for k in self.headers:
            lk = k.lower()
            if lk in _HOP or lk in ("host", "content-length", "accept-encoding"):
                continue
            fwd[k] = self.headers[k]
        fwd["X-Cardinal-Student"] = sess["student_id"]     # trusted identity
        fwd["X-Cardinal-Session"] = sess["sid"]
        req = urllib.request.Request(target, data=body, method=self.command, headers=fwd)
        try:
            resp = _OPENER.open(req, timeout=40)
        except urllib.error.HTTPError as e:
            resp = e                                        # 3xx/4xx/5xx relayed as-is
        except Exception as e:  # noqa: BLE001
            return self._send(502, "lab unreachable: %s" % html.escape(str(e)),
                              "text/plain; charset=utf-8")
        status = getattr(resp, "status", None) or getattr(resp, "code", 200)
        payload = resp.read()
        self.send_response(status)
        for k, v in resp.headers.items():
            if k.lower() in _HOP or k.lower() in ("content-length", "content-encoding"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    # --- admin console (instructor) ---
    def _is_admin(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", "")).get(ADMIN_COOKIE)
            return c is not None and hmac.compare_digest(c.value, ADMIN_TOKEN)
        except Exception:
            return False

    def _admin_get(self, path):
        if path == PLAT + "/admin/logout":
            return self._redirect(PLAT + "/admin",
                                  cookie="%s=; Max-Age=0; Path=/; SameSite=Lax" % ADMIN_COOKIE)
        if not self._is_admin():
            return self._send(200, admin_login_page())
        if path in (PLAT + "/admin", PLAT + "/admin/"):
            return self._send(200, admin_dashboard())
        if path.startswith(PLAT + "/admin/student/"):
            return self._send(200, admin_student_page(urllib.parse.unquote(path.rsplit("/", 1)[-1])))
        return self._send(404, "not found\n", "text/plain; charset=utf-8")

    def _admin_post(self, path):
        n = int(self.headers.get("Content-Length", "0") or "0")
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")) if n else {}
        if path == PLAT + "/admin/login":
            tok = (form.get("token", [""])[0]).strip()
            if tok and hmac.compare_digest(tok, ADMIN_TOKEN):
                return self._redirect(PLAT + "/admin",
                                      cookie="%s=%s; Path=/; HttpOnly; SameSite=Lax" % (ADMIN_COOKIE, ADMIN_TOKEN))
            return self._send(403, admin_login_page("Invalid token."))
        if not self._is_admin():
            return self._send(403, admin_login_page())
        if path == PLAT + "/admin/teardown":
            lab_id = (form.get("lab_id", [""])[0]).strip()
            if lab_id:
                try:
                    orchestrator.destroy_lab(lab_id, keep_logs=False)
                except Exception:  # noqa: BLE001
                    pass
                for l in store.list_labs():
                    if l["lab_id"] == lab_id:
                        store.remove_lab(l["student_id"])
                        break
            return self._redirect(PLAT + "/admin")
        return self._send(404, "not found\n", "text/plain; charset=utf-8")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == PLAT + "/healthz":
            return self._send(200, "ok\n", "text/plain; charset=utf-8")
        if path == PLAT + "/logout":
            sid = self._sid()
            if sid:
                store.end_session(sid)
            return self._redirect(PLAT + "/", cookie="%s=; Max-Age=0; Path=/; SameSite=Lax" % COOKIE)
        if path.startswith(PLAT + "/admin"):
            return self._admin_get(path)
        sess = store.get_session(self._sid())
        if path == PLAT or path == PLAT + "/" or path == PLAT + "/me":
            return self._send(200, me_page(sess)) if sess else self._send(200, select_page())
        if path == PLAT + "/submit":
            if not sess:
                return self._redirect(PLAT + "/")
            return (self._send(200, submit_page(sess)) if store.get_lab_for_student(sess["student_id"])
                    else self._redirect(PLAT + "/"))
        # everything else is the lab, proxied
        if not sess:
            return self._redirect(PLAT + "/")
        return self._proxy(sess)

    def _finalize(self, sess, lab, form):
        """Pull + snapshot the lab's logs, grade each submitted target logs-first,
        record the submission, then tear the lab down."""
        lab_shared = os.path.join(orchestrator.STATE, lab["lab_id"], "shared")
        snap = os.path.join(os.path.dirname(store.DB_PATH), "submissions",
                            sess["student_id"], str(int(time.time())))
        try:
            shutil.copytree(lab_shared, snap, dirs_exist_ok=True)
        except Exception:  # noqa: BLE001
            os.makedirs(snap, exist_ok=True)
        try:
            manifest = json.load(open(os.path.join(snap, "schema.json")))
        except Exception:  # noqa: BLE001
            manifest = {}
        since_ms = int(lab.get("created_at") or 0) * 1000
        trace_path = os.path.join(snap, "trace.jsonl")
        verdicts = {}
        for t in grade.TARGETS:
            val = (form.get(t, [""])[0]).strip()
            if val:
                verdicts[t] = grade.grade(manifest, trace_path, sess["student_id"], val, t, since_ms)
        store.record_submission(sess["student_id"], sess["sid"], lab["lab_id"], lab["seed"], snap, verdicts)
        try:
            orchestrator.destroy_lab(lab["lab_id"], keep_logs=False)
        except Exception:  # noqa: BLE001
            pass
        store.remove_lab(sess["student_id"])
        return verdicts

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.startswith(PLAT + "/admin"):
            return self._admin_post(path)
        sess = store.get_session(self._sid())
        if path == PLAT + "/join":
            n = int(self.headers.get("Content-Length", "0") or "0")
            form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")) if n else {}
            student_id = (form.get("student", [""])[0]).strip()
            if not store.get_student(student_id):
                return self._send(400, _page("Unknown", "<div class=card>Unknown student.</div>"))
            sid = store.create_session(student_id)
            return self._redirect(PLAT + "/", cookie="%s=%s; Path=/; HttpOnly; SameSite=Lax" % (COOKIE, sid))
        if path == PLAT + "/lab/start":
            if not sess:
                return self._redirect(PLAT + "/")
            lab = store.get_lab_for_student(sess["student_id"])
            if not lab:
                try:
                    info = orchestrator.spawn_lab(sess["student_id"])
                    store.record_lab(info["lab_id"], sess["student_id"], info["url"], info["seed"])
                except Exception as e:  # noqa: BLE001
                    return self._send(200, me_page(sess, note="Spawn failed: %s" % e))
            return self._redirect("/")
        if path == PLAT + "/submit":
            if not sess:
                return self._redirect(PLAT + "/")
            lab = store.get_lab_for_student(sess["student_id"])
            if not lab:
                return self._redirect(PLAT + "/")
            n = int(self.headers.get("Content-Length", "0") or "0")
            form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")) if n else {}
            return self._send(200, report_page(sess, self._finalize(sess, lab, form)))
        # everything else is the lab, proxied
        if not sess:
            return self._redirect(PLAT + "/")
        return self._proxy(sess)

    do_PUT = do_POST
    do_DELETE = do_POST
    do_HEAD = do_GET

    def log_message(self, fmt, *args):
        sys.stderr.write("[control] %s - %s\n" % (self.address_string(), fmt % args))


def main():
    store.init()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    sys.stderr.write("[control] lab platform on %s:%d  (%d students)\n"
                     % (BIND, PORT, len(store.list_students())))
    sys.stderr.write("[control] instructor console at %s/admin\n" % PLAT)
    if _ADMIN_MINTED:
        sys.stderr.write("[control] admin token (set CARDINAL_ADMIN_TOKEN to choose your own): %s\n"
                         % ADMIN_TOKEN)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
