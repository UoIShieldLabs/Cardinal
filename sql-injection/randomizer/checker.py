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


def _default_manifest():
    """Pick the shared dir by DIRECTORY (the manifest file may not exist until the
    first reshuffle). Prefer the repo's shared/ (the host path randomize.sh writes),
    falling back to /shared when run inside a container."""
    repo_shared = os.path.join(HERE, "..", "shared")
    if os.path.isdir(repo_shared):
        return os.path.normpath(os.path.join(repo_shared, "schema.json"))
    return "/shared/schema.json"


MANIFEST = os.environ.get("CARDINAL_MANIFEST") or _default_manifest()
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


# Markers that distinguish an injected query from the app's normal ones (used to
# recognise a blind-extraction step against the secret's table).
INJECTION_MARKERS = ("UNION", "SUBSTR", "ASCII(", "SLEEP(", "BENCHMARK(",
                     "INFORMATION_SCHEMA", "OR 1=1", "OR '1'='1", "EXTRACTVALUE", "0X")


def secret_table(manifest, target):
    """Physical table that holds a target's secret in this instance."""
    s = manifest.get("secrets", {})
    if target in ("user_password", "admin_password"):
        return s.get("credentials", {}).get("table")
    if target in ("flag", "smtp_password"):
        return s.get("settings", {}).get("table")
    if target == "api_key":
        return s.get("api_keys", {}).get("table")
    return None


def _events_for(actor, start_ms):
    """This actor's forum events since the instance was created, in time order."""
    evs = []
    for ev in _read_trace():
        ts = ev.get("ts")
        if ts is None or ts < start_ms:
            continue
        if actor and ev.get("actor") != actor:
            continue
        evs.append(ev)
    evs.sort(key=lambda e: e.get("ts", 0))
    return evs


def _sql_of(ev):
    return " ".join((q.get("sql") or "") for q in (ev.get("queries") or [])) or (ev.get("sql") or "")


def _step_view(ev):
    args = (ev.get("input", {}) or {}).get("args", {})
    payload = {k: v for k, v in args.items()
               if k in ("q", "id", "sort", "key", "label", "user", "value", "decode", "impl")}
    return {"ts": ev.get("ts"), "method": ev.get("method"), "path": ev.get("path"),
            "payload": payload, "sql": _sql_of(ev), "status": ev.get("status")}


def evaluate(manifest, actor, value, target, created_mtime):
    """Logs-first evaluation. Reconstruct THIS actor's step-by-step trail for the
    instance and decide how well their own actions back the submitted secret.

    Returns (t_start_ms, verdict, trail_steps, evidence_ts_set):
      verified-in-band : the secret appears in one of their responses
      verified-blind   : their trail injects against the secret's table (no in-band leak)
      unverified       : nothing in their trail attacks the secret (likely copied)
    """
    start_ms = int((created_mtime or time.time()) * 1000)
    evs = _events_for(actor, start_ms)
    first = evs[0].get("ts", start_ms) if evs else start_ms

    evidence = set()
    verdict = "unverified"
    if value:
        # in-band: the secret surfaced in one of their own responses
        for ev in evs:
            blob = json.dumps(ev.get("output", {}), default=str) + json.dumps(ev.get("queries", []), default=str)
            if value in blob:
                verdict = "verified-in-band"
                evidence = {ev.get("ts")}
                break
        if verdict == "unverified":
            tbl = (secret_table(manifest, target) or "").upper()
            for ev in evs:
                sql = _sql_of(ev).upper()
                if tbl and tbl in sql and any(m in sql for m in INJECTION_MARKERS):
                    evidence.add(ev.get("ts"))
            if evidence:
                verdict = "verified-blind"
    if not actor:
        verdict = "unattributed"            # no handle set -> can't tie steps to them
    return first, verdict, [_step_view(e) for e in evs], evidence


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
h2{font-size:16px;font-weight:600;margin:0 0 12px}
.sub{color:var(--muted);font-size:13px;margin:0 0 14px}
label{display:block;font-weight:600;font-size:13px;margin:12px 0 5px}
input,select{width:100%;padding:8px 10px;border:1px solid var(--border2);border-radius:4px;
  font-size:14px;font-family:inherit;background:#fff;color:var(--ink)}
.btn{display:inline-block;background:var(--link);color:#fff;border:1px solid var(--link2);
  border-radius:4px;padding:9px 14px;font-size:14px;cursor:pointer;margin-top:16px}
.btn:hover{background:var(--link2)}
.flash{padding:10px 14px;border-radius:5px;margin-top:16px;font-size:14px}
.flash.ok{background:#e6f3e6;border:1px solid #cfe8cf;color:#3c763d}
.flash.err{background:#fdf2f2;border:1px solid #f3c6c6;color:#9b2c2c}
.flash.warn{background:#fff8e6;border:1px solid #f0d58a;color:#8a6d00}
.flash .meta{font-size:12px;margin-top:4px;opacity:.85}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px}
tr.evi{background:#fffaf3}
.pill{display:inline-block;border-radius:4px;padding:2px 8px;font-size:12px}
.pill.easy{background:#e6f3e6;color:#3c763d}.pill.medium{background:#fff4e5;color:#b45f06}
.pill.hard{background:#fdf2f2;color:#9b2c2c}
code{font:12px Consolas,Monaco,monospace;background:#f6f6f6;padding:1px 5px;border-radius:3px;color:#3b2f2f}
td code{display:inline-block;white-space:pre-wrap;word-break:break-all;max-width:320px}
.muted{color:var(--muted)}
"""

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cardinal — Submit a Recovered Secret</title>
<style>__STYLE__</style></head><body>
<header class="topbar"><span class="brand">Cardinal <b>Q&amp;A</b></span>
  <span class="tool">· Submission checker</span></header>
<div class="wrap">
<div class="card">
  <h1>Submit a recovered secret</h1>
  <p class="sub">__INSTANCE__</p>
  <form method="post" action="/submit">
    <label>Target</label>
    <select name="target">__OPTIONS__</select>
    <label>Recovered value</label>
    <input name="value" placeholder="paste the secret you extracted" autocomplete="off">
    <label>Your handle <span class="muted" style="font-weight:400">(for the log)</span></label>
    <input name="actor" placeholder="e.g. team3" autocomplete="off">
    <button class="btn" type="submit">Submit</button>
  </form>
  __RESULT__
</div>
<div class="card">
  <h2>Recent solves</h2>
  <table><thead><tr><th>when</th><th>actor</th><th>target</th><th>difficulty</th>
    <th>time&nbsp;to&nbsp;crack</th><th>verdict</th></tr></thead>
  <tbody>__BOARD__</tbody></table>
</div>
</div></body></html>"""


def _flash(kind, msg, meta=""):
    extra = ('<div class="meta">%s</div>' % meta) if meta else ""
    return '<div class="flash %s">%s%s</div>' % (kind, msg, extra)


_VERDICT = {
    "verified-in-band": ("verified · in-band", "ok"),
    "verified-blind": ("verified · blind extraction", "ok"),
    "unverified": ("UNVERIFIED — your log shows no attack on this secret (possible copy)", "warn"),
    "unattributed": ("unattributed — set a handle via ?who=&lt;you&gt; on the forum to be graded", "warn"),
}


def _trail_html(trail, evidence):
    if not trail:
        return ('<h2 style="margin-top:18px">Your actions</h2>'
                '<p class="muted">No recorded forum actions for this handle on this instance. '
                'Set one with <code>?who=&lt;you&gt;</code> on the forum, then run your attack.</p>')
    rows = []
    for i, s in enumerate(trail, 1):
        is_evi = s["ts"] in evidence
        payload = html.escape(json.dumps(s["payload"])) if s["payload"] else "—"
        sql = html.escape((s["sql"] or "")[:200]) or "—"
        star = " ★" if is_evi else ""
        rows.append("<tr%s><td>%d%s</td><td>%s %s</td><td><code>%s</code></td><td><code>%s</code></td></tr>"
                    % (" class='evi'" if is_evi else "", i, star,
                       html.escape(s["method"] or ""), html.escape(s["path"] or ""), payload, sql))
    return ("<h2 style='margin-top:18px'>Your actions — %d steps "
            "<span class='muted' style='font-weight:400;font-size:12px'>(★ = the step that extracted it)</span></h2>"
            "<table><thead><tr><th>#</th><th>request</th><th>payload</th><th>SQL executed</th></tr></thead>"
            "<tbody>%s</tbody></table>" % (len(trail), "".join(rows)))


def _result_ok(target, difficulty, elapsed_s, verdict, trail, evidence):
    label, kind = _VERDICT.get(verdict, (verdict, "warn"))
    meta = "Time to crack: %.1fs · %s" % (elapsed_s, label)
    flash = _flash(kind, "Correct value — <b>%s</b> <span class='pill %s'>%s</span>" % (
        html.escape(TARGET_LABEL[target]), difficulty, difficulty), meta=meta)
    return flash + _trail_html(trail, evidence)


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
        v = r.get("verdict") or "—"
        vshort = {"verified-in-band": "verified (in-band)", "verified-blind": "verified (blind)",
                  "unverified": "UNVERIFIED", "unattributed": "unattributed"}.get(v, v)
        vcolor = "#3c763d" if isinstance(v, str) and v.startswith("verified") else "#8a6d00"
        out.append("<tr><td>%s</td><td>%s</td><td>%s</td><td><span class='pill %s'>%s</span></td>"
                   "<td>%s</td><td><span style='color:%s'>%s</span></td></tr>" % (
                       when, html.escape(str(r.get("actor") or "—")), html.escape(str(r.get("target"))),
                       d, d, ("%.1fs" % et if et is not None else "—"), vcolor, html.escape(vshort)))
    return "".join(out) or "<tr><td colspan='6' class='muted'>No solves yet.</td></tr>"


def render(result_html=""):
    m, _ = load_manifest()
    if m:
        key = answer_key(m)
        instance = "Active instance: seed %s, %d tables. Submit what you extracted." % (
            m.get("seed"), len(m.get("tables", {})))
    else:
        key = {}
        instance = "No randomized instance is active. Ask the instructor to run the randomizer."
    return (PAGE.replace("__STYLE__", STYLE)
                .replace("__INSTANCE__", html.escape(instance))
                .replace("__OPTIONS__", _options(key))
                .replace("__RESULT__", result_html)
                .replace("__BOARD__", _board()))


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
            self._send(409, render(_flash("err", "No active instance to grade.")))
            return
        key = answer_key(m)
        if target not in key:
            self._send(400, render(_flash("err", "Unknown target.")))
            return

        correct = bool(value) and _match(value, key[target])
        now_ms = int(time.time() * 1000)
        t_start, verdict, trail, evidence = evaluate(
            m, actor, value if correct else "", target, mtime)
        elapsed_s = round(max(0, now_ms - t_start) / 1000.0, 1)
        difficulty = DIFFICULTY.get(target, "")

        log_submission({
            "ts": now_ms, "actor": actor, "target": target, "difficulty": difficulty,
            "correct": correct, "elapsed_s": elapsed_s if correct else None,
            "verdict": verdict if correct else None, "steps": len(trail),
            "instance_seed": m.get("seed"),
        })

        if correct:
            self._send(200, render(_result_ok(target, difficulty, elapsed_s, verdict, trail, evidence)))
        else:
            self._send(200, render(_flash("err", "Incorrect. Keep going.")))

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
