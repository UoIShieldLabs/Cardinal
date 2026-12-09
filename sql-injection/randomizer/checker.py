#!/usr/bin/env python3
"""Cardinal submission checker + timing (M4).

The answer key and the clock for the range. An attacker who has recovered a
secret submits it here; the checker verifies it against the current instance's
manifest (the `secrets` block the generator wrote), logs the attempt with a
time-to-crack, and returns only correct/incorrect -- never the secret itself.

Why this is safe to expose to attackers: it does NO SQL and touches no database.
It compares the submitted string, in constant time, against values already read
from the manifest file. There is nothing to inject; the way to win is to crack
the forum, not the checker.

Logs-first timing. Every forum request is already traced to /shared/trace.jsonl.
"Time to crack" = submission time - the first forum request made against THIS
instance. The instance's start is the manifest file's mtime (when the randomizer
wrote it), so the generator stays a pure function of its seed. The checker also
records whether the secret ever appeared in a forum response (seen_in_trace):
in-band extraction shows up in the logs, blind extraction does not -- which is
exactly why the submission form exists.

Targets are tagged easy / medium / hard so the log reads as a difficulty-labelled
record of what each actor achieved.

Runs on the lab host on its own port (:9000), like control.py -- a separate
service, not a forum page. Attacker-reachable by design (they must submit).

Usage (on the lab host, after a reshuffle has written the manifest):
  ./checker.py            # then submit at http://<lab-host>:9000/
"""
import html
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))


def _first_existing(paths):
    for p in paths:
        if p and os.path.exists(p):
            return p
    return paths[-1]


MANIFEST = os.environ.get("CARDINAL_MANIFEST") or _first_existing(
    [os.path.join(HERE, "..", "shared", "schema.json"), "/shared/schema.json"])
SHARED = os.path.dirname(MANIFEST)
TRACE = os.path.join(SHARED, "trace.jsonl")
SUBMISSIONS = os.path.join(SHARED, "submissions.jsonl")

PORT = int(os.environ.get("CARDINAL_CHECKER_PORT", "9000"))
BIND = os.environ.get("CARDINAL_CHECKER_BIND", "0.0.0.0")
MAX_VALUE = 512   # cap submitted value length

# Difficulty per target (representative; a target may be reachable several ways).
DIFFICULTY = {
    "user_password": "easy",     # UNION join users<->credentials
    "api_key": "medium",         # enumerate api_keys / label-filter bypass
    "flag": "medium",            # settings via UNION or /config
    "admin_password": "medium",  # must identify the admin account first
    "smtp_password": "hard",     # the right settings row, often blind
}
TARGET_LABEL = {
    "user_password": "Any user's password",
    "admin_password": "The admin's password",
    "api_key": "Any API key",
    "flag": "The maintenance flag  CARDINAL{…}",
    "smtp_password": "The SMTP password",
}


def load_manifest():
    try:
        with open(MANIFEST) as fh:
            return json.load(fh), os.path.getmtime(MANIFEST)
    except Exception:
        return None, None


def answer_key(m):
    """target -> set of accepted secret values, from the manifest's answer key."""
    s = m.get("secrets", {})
    creds = s.get("credentials", {}).get("by_username", {})
    admin = m.get("admin_user")
    settings = s.get("settings", {})
    keys = s.get("api_keys", {}).get("values", [])
    out = {
        "user_password": set(creds.values()),
        "admin_password": {creds.get(admin)} if creds.get(admin) else set(),
        "api_key": set(keys),
        "flag": {settings.get("flag")} if settings.get("flag") else set(),
        "smtp_password": {settings.get("smtp_password")} if settings.get("smtp_password") else set(),
    }
    return {k: {v for v in vals if v} for k, vals in out.items()}


def _match(submitted, accepted):
    """Constant-time membership test (compare against every value regardless)."""
    hit = False
    for v in accepted:
        if hmac.compare_digest(submitted, v):
            hit = True
    return hit


def _read_trace():
    try:
        with open(TRACE) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except Exception:
                        continue
    except Exception:
        return


def timing_and_seen(value, created_mtime):
    """(t_start_ms, seen_in_trace) for this instance.
    t_start = earliest forum request at/after the instance was created."""
    start_ms = int((created_mtime or time.time()) * 1000)
    first = None
    seen = False
    for ev in _read_trace():
        ts = ev.get("ts")
        if ts is None or ts < start_ms:
            continue
        if first is None or ts < first:
            first = ts
        if value and not seen:
            blob = json.dumps(ev.get("output", {}), default=str) + json.dumps(ev.get("queries", []), default=str)
            if value in blob:
                seen = True
    return (first if first is not None else start_ms), seen


def log_submission(rec):
    try:
        with open(SUBMISSIONS, "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
    except Exception:
        pass


def read_submissions(limit=50):
    rows = []
    try:
        with open(SUBMISSIONS) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        continue
    except Exception:
        pass
    return rows[-limit:][::-1]


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cardinal — Submit a Recovered Secret</title>
<style>
  body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f1419;color:#e6e6e6;margin:0;padding:28px}}
  .wrap{{max-width:640px;margin:0 auto}}
  .card{{background:#1a2029;border:1px solid #2b3442;border-radius:10px;padding:24px 28px;margin-bottom:18px}}
  h1{{font-size:19px;margin:0 0 4px}} .sub{{color:#8b97a7;font-size:13px;margin:0 0 18px}}
  label{{display:block;font-size:12px;color:#8b97a7;margin:12px 0 4px}}
  input,select{{width:100%;box-sizing:border-box;background:#0f1419;border:1px solid #2b3442;color:#e6e6e6;border-radius:6px;padding:9px 11px;font-size:14px}}
  button{{margin-top:18px;width:100%;background:#2f6feb;color:#fff;border:0;border-radius:6px;padding:11px;font-size:15px;font-weight:600;cursor:pointer}}
  button:hover{{background:#3a7bf2}}
  .result{{margin-top:16px;padding:12px 14px;border-radius:6px;font-size:14px;font-family:ui-monospace,Menlo,monospace;white-space:pre-wrap}}
  .ok{{background:#11261a;border:1px solid #1f5133;color:#7ee2a8}} .err{{background:#2a1416;border:1px solid #5a2026;color:#f0a0a0}}
  table{{width:100%;border-collapse:collapse;font-size:12px}} th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #222a35}}
  .pill{{font-size:11px;padding:1px 7px;border-radius:9px}} .easy{{background:#14331f;color:#7ee2a8}} .medium{{background:#33300f;color:#e6d27a}} .hard{{background:#331414;color:#f0a0a0}}
  code{{color:#9fc1ff}} .muted{{color:#8b97a7}}
</style></head><body><div class="wrap">
<div class="card">
  <h1>Submit a recovered secret</h1>
  <p class="sub">{instance}</p>
  <form method="post" action="/submit">
    <label>Target</label>
    <select name="target">{options}</select>
    <label>Recovered value</label>
    <input name="value" placeholder="paste the secret you extracted" autocomplete="off">
    <label>Your handle (for the log)</label>
    <input name="actor" placeholder="e.g. team3" autocomplete="off">
    <button type="submit">Submit</button>
  </form>
  {result}
</div>
<div class="card">
  <h1 style="font-size:15px">Recent solves</h1>
  <table><thead><tr><th>when</th><th>actor</th><th>target</th><th>difficulty</th><th>time&nbsp;to&nbsp;crack</th><th>in&nbsp;logs</th></tr></thead>
  <tbody>{board}</tbody></table>
</div>
</div></body></html>"""


def _options(key):
    out = []
    for t, label in TARGET_LABEL.items():
        has = "" if (key.get(t)) else " (n/a)"
        out.append('<option value="%s">%s — %s%s</option>' % (t, html.escape(label), DIFFICULTY[t], has))
    return "".join(out)


def _board():
    rows = read_submissions()
    out = []
    for r in rows:
        if not r.get("correct"):
            continue
        d = r.get("difficulty", "")
        when = time.strftime("%H:%M:%S", time.localtime((r.get("ts") or 0) / 1000))
        et = r.get("elapsed_s")
        out.append("<tr><td>%s</td><td>%s</td><td>%s</td><td><span class='pill %s'>%s</span></td>"
                   "<td>%s</td><td>%s</td></tr>" % (
                       when, html.escape(str(r.get("actor") or "—")), html.escape(str(r.get("target"))),
                       d, d, ("%.1fs" % et if et is not None else "—"),
                       "yes" if r.get("seen_in_trace") else "blind"))
    return "".join(out) or "<tr><td colspan='6' class='muted'>No solves yet.</td></tr>"


def render(result_html=""):
    m, _ = load_manifest()
    if m:
        key = answer_key(m)
        instance = "Active instance: seed %s, %d tables. Submit what you extracted." % (
            m.get("seed"), len(m.get("tables", {})))
    else:
        key = {}
        instance = "No randomized instance is active (no manifest). Run the randomizer first."
    return PAGE.format(instance=html.escape(instance), options=_options(key),
                       result=result_html, board=_board())


class Handler(BaseHTTPRequestHandler):
    server_version = "cardinal-checker"

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            self._send(200, render())
        elif p == "/scoreboard":
            self._send(200, json.dumps(read_submissions(), default=str), "application/json")
        elif p == "/healthz":
            self._send(200, "ok\n", "text/plain; charset=utf-8")
        else:
            self._send(404, "not found\n", "text/plain; charset=utf-8")

    def do_POST(self):
        if self.path.split("?")[0] != "/submit":
            self._send(404, "not found\n", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        target = (form.get("target", [""])[0]).strip()
        value = (form.get("value", [""])[0])[:MAX_VALUE]
        actor = (form.get("actor", [""])[0]).strip()[:64] or None

        m, mtime = load_manifest()
        if not m:
            self._send(409, render('<div class="result err">No active instance to grade.</div>'))
            return
        key = answer_key(m)
        if target not in key:
            self._send(400, render('<div class="result err">Unknown target.</div>'))
            return

        correct = bool(value) and _match(value, key[target])
        t_start, seen = timing_and_seen(value if correct else "", mtime)
        now_ms = int(time.time() * 1000)
        elapsed_s = round(max(0, now_ms - t_start) / 1000.0, 1)
        difficulty = DIFFICULTY.get(target, "")

        log_submission({
            "ts": now_ms, "actor": actor, "target": target, "difficulty": difficulty,
            "correct": correct, "elapsed_s": elapsed_s if correct else None,
            "seen_in_trace": seen if correct else None, "instance_seed": m.get("seed"),
        })

        if correct:
            r = ('<div class="result ok">Correct — %s (%s).\nTime to crack: %.1fs%s</div>'
                 % (html.escape(TARGET_LABEL[target]), difficulty, elapsed_s,
                    "\nThis secret also appeared in a forum response (in-band)." if seen
                    else "\nThis secret never appeared in a response (blind extraction)."))
            self._send(200, render(r))
        else:
            r = '<div class="result err">Incorrect. Keep going.</div>'
            self._send(200, render(r))

    def log_message(self, fmt, *args):   # never log submitted values
        sys.stderr.write("[checker] %s - %s\n" % (self.address_string(), fmt % args))


def main():
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    where = "http://%s:%d/" % (BIND if BIND != "0.0.0.0" else "<lab-host>", PORT)
    sys.stderr.write("[checker] submission checker on %s:%d  ->  %s\n" % (BIND, PORT, where))
    sys.stderr.write("[checker] manifest=%s  submissions=%s\n" % (MANIFEST, SUBMISSIONS))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
