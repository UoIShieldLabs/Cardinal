"""Request → SQL → output tracer for the behind-the-scenes Inspector.

A route optionally calls ``record_query(sql, rows)`` to attach the SQL it ran and
the rows it got back. An ``after_request`` hook then writes ONE JSON line per
request to ``/shared/trace.jsonl`` capturing the whole flow: the request (method,
path, query/form args, client), the SQL the app built, and the rows the DB
returned. The Inspector pane polls these and shows them like DevTools' network
panel — each request expandable into its end-to-end flow.

Everything here is best-effort and wrapped so it can never break a response.
"""
import json
import os
import time

from flask import g, request

TRACE_FILE = os.environ.get("TRACE_FILE", "/shared/trace.jsonl")


def record_query(sql, rows=None):
    """Called from a route (once per statement it runs): append the executed SQL
    and its rows. A request may run several queries (e.g. a vote: SELECT the
    existing vote, write it, update the score) -- the Inspector shows all of them
    in order as the request's flow."""
    try:
        qs = getattr(g, "_trace_queries", None)
        if qs is None:
            qs = []
            g._trace_queries = qs
        rowcount, sample = _rows_sample(rows)
        qs.append({"sql": sql, "rowcount": rowcount, "rows": sample})
    except Exception:
        pass


def _client():
    return (request.headers.get("X-Real-IP")
            or (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or None)
            or request.remote_addr or "?")


def _rows_sample(rows):
    """Normalise DB rows (DictCursor dicts, a single row, or None) to a small list."""
    if rows is None:
        return None, []
    if isinstance(rows, (list, tuple)):
        sample = [dict(r) if hasattr(r, "keys") else r for r in list(rows)[:25]]
        return len(rows), sample
    # a single fetchone() row
    return 1, [dict(rows) if hasattr(rows, "keys") else rows]


def after_request(resp):
    try:
        path = request.path
        if path.startswith("/monitor") or path.startswith("/static") or path == "/favicon.ico":
            return resp
        qs = getattr(g, "_trace_queries", None) or []
        first = qs[0] if qs else {"sql": None, "rowcount": None, "rows": []}
        event = {
            "ts": round(time.time() * 1000),   # epoch ms; the pane renders it in the viewer's local time
            "method": request.method,
            "path": (request.full_path[:-1] if request.full_path.endswith("?") else request.full_path),
            "route": request.endpoint,
            "client": _client(),
            "actor": g.get("actor"),
            "session": g.get("actor_session"),
            "status": resp.status_code,
            "input": {
                "args": {k: request.args.getlist(k) for k in request.args},
                "form": {k: request.form.getlist(k) for k in request.form},
            },
            # First query kept as sql/output for backward compat; full list in queries.
            "sql": first.get("sql"),
            "output": {"rowcount": first.get("rowcount"), "rows": first.get("rows", [])},
            "queries": qs,
        }
        with open(TRACE_FILE, "a") as fh:
            fh.write(json.dumps(event, default=str) + "\n")
    except Exception:
        pass
    return resp
