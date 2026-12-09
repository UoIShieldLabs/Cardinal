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

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cardinal — Randomizer Control</title>
<style>
  body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f1419;
       color:#e6e6e6;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}}
  .card{{background:#1a2029;border:1px solid #2b3442;border-radius:10px;padding:28px 32px;
        width:420px;max-width:92vw;box-shadow:0 8px 40px rgba(0,0,0,.4)}}
  h1{{font-size:18px;margin:0 0 4px}} .sub{{color:#8b97a7;font-size:13px;margin:0 0 20px}}
  label{{display:block;font-size:12px;color:#8b97a7;margin:14px 0 4px}}
  input{{width:100%;box-sizing:border-box;background:#0f1419;border:1px solid #2b3442;color:#e6e6e6;
         border-radius:6px;padding:9px 11px;font-size:14px}}
  button{{margin-top:20px;width:100%;background:#2f6feb;color:#fff;border:0;border-radius:6px;
          padding:11px;font-size:15px;font-weight:600;cursor:pointer}}
  button:hover{{background:#3a7bf2}}
  .result{{margin-top:18px;padding:12px 14px;border-radius:6px;font-size:13px;white-space:pre-wrap;
           font-family:ui-monospace,Menlo,monospace}}
  .ok{{background:#11261a;border:1px solid #1f5133;color:#7ee2a8}}
  .err{{background:#2a1416;border:1px solid #5a2026;color:#f0a0a0}}
  code{{color:#9fc1ff}}
</style></head><body>
<div class="card">
  <h1>Randomizer Control</h1>
  <p class="sub">Reshuffle the range: new table/column names, data and secrets. The
     attack methodology is unchanged.</p>
  <form method="post" action="/randomize">
    <label>Control token</label>
    <input name="token" type="password" value="{token_val}" placeholder="instructor token" autofocus>
    <label>Seed (optional — blank = random; a number reproduces that instance)</label>
    <input name="seed" type="text" value="{seed_val}" placeholder="e.g. 4172">
    <button type="submit">Randomize now</button>
  </form>
  {result}
</div></body></html>"""


def _render(result_html="", token_val="", seed_val=""):
    return PAGE.format(result=result_html, token_val=html.escape(token_val, quote=True),
                       seed_val=html.escape(seed_val, quote=True))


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
            r = '<div class="result err">Rejected: invalid control token.</div>'
            self._send(403, _render(r, token, seed_raw))
            return

        seed = None
        if seed_raw:
            if not _SEED_RE.match(seed_raw):
                r = '<div class="result err">Seed must be digits only.</div>'
                self._send(400, _render(r, token, seed_raw))
                return
            seed = seed_raw

        try:
            rc, out, err = _run_randomize(seed)
        except subprocess.TimeoutExpired:
            self._send(504, _render('<div class="result err">Randomize timed out.</div>',
                                    token, seed_raw))
            return
        except Exception as e:  # noqa: BLE001 - surface any launcher failure
            self._send(500, _render('<div class="result err">%s</div>' % html.escape(str(e)),
                                    token, seed_raw))
            return

        if rc == 0:
            new_seed = out.splitlines()[-1] if out else "?"
            body = ("Instance rebuilt.\nseed = %s\nreproduce: ./randomize.sh --seed %s\n\n%s"
                    % (new_seed, new_seed, err))
            r = '<div class="result ok">%s</div>' % html.escape(body)
            self._send(200, _render(r, token, new_seed))
        else:
            body = "randomize.sh failed (exit %d)\n\n%s\n%s" % (rc, out, err)
            r = '<div class="result err">%s</div>' % html.escape(body)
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
