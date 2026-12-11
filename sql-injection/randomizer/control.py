#!/usr/bin/env python3
"""Cardinal randomizer -- instructor control service (M3).

A small, token-guarded web control that lets an instructor reshuffle the range
from another machine by clicking a button, instead of SSHing in to run
randomize.sh. It runs ON THE LAB HOST (only the host can reach the DB and the
containers, exactly like expose-ui.sh), on its own port -- NOT a forum page and
NOT on the forum's port, so it stays off the attack surface.

Guard model (lab-appropriate, not internet-grade):
  * A shared token is required for every state-changing request; it is compared
    in constant time. If CARDINAL_CONTROL_TOKEN is unset, a random one is
    generated and printed at start-up.
  * The only accepted input is an optional integer seed; it is validated as
    digits and passed to randomize.sh as a separate argv item (never through a
    shell), so there is no command-injection surface.
  * Bind address/port are configurable. Default :9443 matches the plan. This is
    plain HTTP + token; for exposure beyond a trusted lab network, front it with
    TLS or just use SSH + ./randomize.sh (the zero-exposure alternative).

Usage (on the lab host):
  CARDINAL_CONTROL_TOKEN=some-long-secret ./control.py        # or let it mint one
  # then from any machine: browse to http://<host>:9443/  and enter the token
"""
import html
import hmac
import os
import re
import secrets
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
RANDOMIZE = os.path.join(HERE, "randomize.sh")

PORT = int(os.environ.get("CARDINAL_CONTROL_PORT", "9443"))
BIND = os.environ.get("CARDINAL_CONTROL_BIND", "0.0.0.0")
TOKEN = os.environ.get("CARDINAL_CONTROL_TOKEN") or secrets.token_urlsafe(24)
_MINTED = "CARDINAL_CONTROL_TOKEN" not in os.environ

_SEED_RE = re.compile(r"^\d{1,9}$")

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
.topbar .tool{color:var(--muted);font-size:13px}
.wrap{max-width:720px;margin:0 auto;padding:26px 20px}
.card{background:var(--card);border:1px solid var(--border);border-radius:6px;padding:20px 22px;margin-bottom:16px}
h1{font-size:22px;font-weight:400;margin:0 0 4px}
.sub{color:var(--muted);font-size:13px;margin:0 0 14px}
label{display:block;font-weight:600;font-size:13px;margin:12px 0 2px}
.hint{color:var(--muted);font-size:12px;font-weight:400;margin:0 0 6px}
input,select{width:100%;padding:8px 10px;border:1px solid var(--border2);border-radius:4px;
  font-size:14px;font-family:inherit;background:#fff;color:var(--ink)}
.btn{display:inline-block;background:var(--link);color:#fff;border:1px solid var(--link2);
  border-radius:4px;padding:9px 14px;font-size:14px;cursor:pointer;margin-top:16px}
.btn:hover{background:var(--link2)}
.flash{padding:10px 14px;border-radius:5px;margin-top:16px;font-size:13px}
.flash.ok{background:#e6f3e6;border:1px solid #cfe8cf;color:#3c763d}
.flash.err{background:#fdf2f2;border:1px solid #f3c6c6;color:#9b2c2c}
.pane{background:#fffaf3;border:1px solid #ffe2bf;border-radius:5px;padding:10px 12px;margin-top:10px}
.pane pre{margin:0;font:12px/1.5 Consolas,Monaco,monospace;white-space:pre-wrap;color:#3b2f2f}
code{font:13px Consolas,Monaco,monospace;background:#f6f6f6;padding:1px 5px;border-radius:3px;color:#3b2f2f}
.muted{color:var(--muted)}
"""

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cardinal — Randomizer Control</title>
<style>__STYLE__</style></head><body>
<header class="topbar"><span class="brand">Cardinal <b>Q&amp;A</b></span>
  <span class="tool">· Randomizer control</span></header>
<div class="wrap"><div class="card">
  <h1>Randomize the range</h1>
  <p class="sub">Rebuild the database with new table/column names, data and secrets.
     The attack methodology is unchanged; the recovered answers change each run.</p>
  <form method="post" action="/randomize">
    <label>Control token</label>
    <div class="hint">The instructor secret that guards this control.</div>
    <input name="token" type="password" value="__TOKEN__" placeholder="instructor token" autofocus>
    <label>Seed <span class="hint" style="display:inline">(optional)</span></label>
    <div class="hint">Blank = a fresh random instance. A number reproduces that exact instance.</div>
    <input name="seed" type="text" value="__SEED__" placeholder="e.g. 4172">
    <button class="btn" type="submit">Randomize now</button>
  </form>
  __RESULT__
</div></div></body></html>"""


def _render(result_html="", token_val="", seed_val=""):
    return (PAGE.replace("__STYLE__", STYLE)
                .replace("__TOKEN__", html.escape(token_val, quote=True))
                .replace("__SEED__", html.escape(seed_val, quote=True))
                .replace("__RESULT__", result_html))


def _flash(kind, msg):
    return '<div class="flash %s">%s</div>' % (kind, msg)


def _pane(text):
    return '<div class="pane"><pre>%s</pre></div>' % html.escape(text)


def _run_randomize(seed):
    """Run randomize.sh on the host. seed is None or a validated digit string."""
    argv = ["bash", RANDOMIZE]
    if seed:
        argv += ["--seed", seed]
    proc = subprocess.run(argv, cwd=HERE, capture_output=True, text=True, timeout=180)
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


class Handler(BaseHTTPRequestHandler):
    server_version = "cardinal-control"

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] == "/":
            self._send(200, _render())
        elif self.path.split("?")[0] == "/healthz":
            self._send(200, "ok\n", "text/plain; charset=utf-8")
        else:
            self._send(404, "not found\n", "text/plain; charset=utf-8")

    def do_POST(self):
        if self.path.split("?")[0] != "/randomize":
            self._send(404, "not found\n", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        token = (form.get("token", [""])[0]).strip()
        seed_raw = (form.get("seed", [""])[0]).strip()

        # Guard: constant-time token check. Fail closed.
        if not token or not hmac.compare_digest(token, TOKEN):
            self._send(403, _render(_flash("err", "Rejected: invalid control token."),
                                    token, seed_raw))
            return

        seed = None
        if seed_raw:
            if not _SEED_RE.match(seed_raw):
                self._send(400, _render(_flash("err", "Seed must be digits only."),
                                        token, seed_raw))
                return
            seed = seed_raw

        try:
            rc, out, err = _run_randomize(seed)
        except subprocess.TimeoutExpired:
            self._send(504, _render(_flash("err", "Randomize timed out."), token, seed_raw))
            return
        except Exception as e:  # noqa: BLE001 - surface any launcher failure
            self._send(500, _render(_flash("err", html.escape(str(e))), token, seed_raw))
            return

        if rc == 0:
            new_seed = html.escape(out.splitlines()[-1] if out else "?")
            r = (_flash("ok", "<b>Instance rebuilt.</b> seed = <code>%s</code> · reproduce with "
                        "<code>./randomize.sh --seed %s</code>" % (new_seed, new_seed))
                 + (_pane(err) if err else ""))
            self._send(200, _render(r, token, out.splitlines()[-1] if out else ""))
        else:
            r = _flash("err", "randomize.sh failed (exit %d)." % rc) + _pane((out + "\n" + err).strip())
            self._send(500, _render(r, token, seed_raw))

    def log_message(self, fmt, *args):   # keep the token out of access logs
        sys.stderr.write("[control] %s - %s\n" % (self.address_string(), fmt % args))


def main():
    if not os.path.exists(RANDOMIZE):
        sys.stderr.write("ERROR: randomize.sh not found next to control.py\n")
        return 1
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    where = "http://%s:%d/" % (BIND if BIND != "0.0.0.0" else "<lab-host>", PORT)
    sys.stderr.write("[control] Randomizer control on %s:%d  ->  %s\n" % (BIND, PORT, where))
    if _MINTED:
        sys.stderr.write("[control] generated control token: %s\n" % TOKEN)
        sys.stderr.write("[control] (set CARDINAL_CONTROL_TOKEN to choose your own)\n")
    else:
        sys.stderr.write("[control] using CARDINAL_CONTROL_TOKEN from the environment\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
