"""Logs-first grading core (pure, parameterized).

Given a manifest (names + answer key), a trace file, and an actor, decide how
well that actor's own recorded actions back a submitted secret:

  verified-in-band : the secret appears in one of their responses
  verified-blind   : their trail injects against the secret's table (markers like
                     UNION/SUBSTRING), with no in-band leak
  unverified       : correct value, no attack on the secret in their log (a copy)
  unattributed     : no actor to attribute to

Shared by the standalone single-lab checker and the platform's per-student grader,
so there is one source of truth for the verdict.
"""
import hmac
import json
import time

INJECTION_MARKERS = ("UNION", "SUBSTR", "ASCII(", "SLEEP(", "BENCHMARK(",
                     "INFORMATION_SCHEMA", "OR 1=1", "OR '1'='1", "EXTRACTVALUE", "0X")

DIFFICULTY = {
    "user_password": "easy", "api_key": "medium", "flag": "medium",
    "admin_password": "medium", "smtp_password": "hard",
}
TARGET_LABEL = {
    "user_password": "Any user's password",
    "admin_password": "The admin's password",
    "api_key": "Any API key",
    "flag": "The maintenance flag  CARDINAL{…}",
    "smtp_password": "The SMTP password",
}
TARGETS = list(TARGET_LABEL)


def answer_key(manifest):
    """target -> set of accepted secret values, from the manifest's answer key."""
    s = manifest.get("secrets", {})
    creds = s.get("credentials", {}).get("by_username", {})
    admin = manifest.get("admin_user")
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


def secret_table(manifest, target):
    s = manifest.get("secrets", {})
    if target in ("user_password", "admin_password"):
        return s.get("credentials", {}).get("table")
    if target in ("flag", "smtp_password"):
        return s.get("settings", {}).get("table")
    if target == "api_key":
        return s.get("api_keys", {}).get("table")
    return None


def read_trace(path):
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except Exception:
                        continue
    except OSError:
        return


def _sql_of(ev):
    return " ".join((q.get("sql") or "") for q in (ev.get("queries") or [])) or (ev.get("sql") or "")


def step_view(ev):
    args = (ev.get("input", {}) or {}).get("args", {})
    payload = {k: v for k, v in args.items()
               if k in ("q", "id", "sort", "key", "label", "user", "value", "decode", "impl")}
    return {"ts": ev.get("ts"), "method": ev.get("method"), "path": ev.get("path"),
            "payload": payload, "sql": _sql_of(ev), "status": ev.get("status")}


def matches(value, accepted):
    """Constant-time membership (compare against every candidate, no early exit)."""
    hit = False
    for v in accepted:
        if hmac.compare_digest(value, v):
            hit = True
    return hit


def grade(manifest, trace_path, actor, value, target, since_ms, now_ms=None):
    """Grade one submission logs-first. Returns a dict with the verdict, the
    attributed trail, and which steps are the extraction evidence."""
    now_ms = now_ms or int(time.time() * 1000)
    accepted = answer_key(manifest).get(target, set())
    correct = bool(value) and matches(value, accepted)

    evs = [e for e in read_trace(trace_path)
           if (e.get("ts") or 0) >= since_ms and (not actor or e.get("actor") == actor)]
    evs.sort(key=lambda e: e.get("ts", 0))
    first = evs[0].get("ts", since_ms) if evs else since_ms
    elapsed = round(max(0, now_ms - first) / 1000.0, 1)

    verdict, evidence = "unverified", set()
    if correct and value:
        for e in evs:
            blob = json.dumps(e.get("output", {}), default=str) + json.dumps(e.get("queries", []), default=str)
            if value in blob:
                verdict, evidence = "verified-in-band", {e.get("ts")}
                break
        if verdict == "unverified":
            tbl = (secret_table(manifest, target) or "").upper()
            for e in evs:
                sql = _sql_of(e).upper()
                if tbl and tbl in sql and any(m in sql for m in INJECTION_MARKERS):
                    evidence.add(e.get("ts"))
            if evidence:
                verdict = "verified-blind"
    if not actor:
        verdict = "unattributed"

    return {"target": target, "correct": correct, "verdict": verdict,
            "elapsed_s": elapsed, "difficulty": DIFFICULTY.get(target, ""),
            "steps": [step_view(e) for e in evs],
            "evidence": sorted(x for x in evidence if x is not None)}
