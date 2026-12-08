"""Directory search -- the SQLi anchor, reflected-XSS sink, and the surface we
use to demonstrate SERVER-SIDE defenses (Tiers 1-3) and the documented attacks
that bypass them.

Toggles (all per request):
  ?impl=concat|param|proc   SQL path (proc = stored-procedure dynamic SQL, Tier 2)
  ?serversan=denylist|escape|allowlist   server-side input sanitization (Tier 1)
  ?id=<expr>                numeric-context filter (Tier 1 escape blind spot)
  ?sort=<col>               ORDER BY identifier, concatenated (Tier 2 param hole)
"""
from urllib.parse import unquote, unquote_to_bytes

from flask import Blueprint, g, redirect, render_template, request, url_for

from ..config import Config, resolve, DECODE_EXTRA
from ..db import (get_conn, SEARCH_IMPLS, filter_directory_by_id,
                  search_directory_param_sorted, get_user_status,
                  secondorder_lookup, search_directory_gbk)
from ..rasp import RaspBlocked
from ..sanitize_server import purify_server
from .. import trace

bp = Blueprint("directory", __name__)


def _rasp_blocked_page(verdict):
    """Render the search page as a 403 when RASP blocks the call."""
    return render_template(
        "search.html", active_nav="directory", term="", results=[],
        impl="rasp-blocked",
        executed_sql="[RASP] blocked: input added query structure.\n"
                     "intended: " + verdict.get("intended_shape", "") + "\n"
                     "final:    " + verdict.get("final_shape", ""),
    ), 403


def _raw_q_bytes(query_string: bytes) -> bytes:
    """Recover the raw, percent-decoded BYTES of ?q=... straight from the request
    line. The charset-confusion attack hinges on a 0xbf lead byte, which Flask's
    normal ``request.args`` decoding would have already mangled into U+FFFD, so
    the GBK path must parse the query string itself."""
    for pair in query_string.split(b"&"):
        if pair.startswith(b"q="):
            return unquote_to_bytes(pair[2:].replace(b"+", b" "))
    return b""


@bp.route("/feed")
def feed():
    """Second-order demo: 'colleagues in my department', built from the current
    user's STORED status. The status was saved via a parameterized profile
    update (safe), but it is re-used here concatenated into the query (unsafe)."""
    user = g.get("session", {}).get("user")
    if not user:
        return redirect(url_for("auth.login"))
    conn = get_conn()
    try:
        status = get_user_status(conn, user["id"])     # safe parameterized read
        results, executed_sql = secondorder_lookup(conn, status)  # unsafe re-use
    finally:
        conn.close()
    trace.record_query(executed_sql, results)
    return render_template("search.html", active_nav="feed", term="",
                           results=results, impl="second-order",
                           executed_sql=executed_sql)


@bp.route("/ask", methods=["GET", "POST"])
def ask():
    """Ask a new question. The INSERT is parameterized (safe) -- posting content
    is a benign action; the vulnerable surfaces are search and login."""
    user = g.get("session", {}).get("user")
    if not user:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "")
        tags = request.form.get("tags", "").strip()
        if title:
            conn = get_conn()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO questions (title, body, author, tags) VALUES (%s, %s, %s, %s)",
                        (title, body, user["username"], tags),
                    )
                    new_id = cur.lastrowid
            finally:
                conn.close()
            trace.record_query(
                "INSERT INTO questions (title, body, author, tags) VALUES (%s, %s, %s, %s)  "
                "-- new question (parameterized)", [])
            return redirect(url_for("comments.record", record_id=new_id))
    return render_template("ask.html", active_nav="directory")


@bp.route("/tags")
def tags():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT tags FROM questions")
            rows = cur.fetchall()
    finally:
        conn.close()
    trace.record_query("SELECT tags FROM questions", rows)
    counts = {}
    for r in rows:
        for t in (r["tags"] or "").split(","):
            t = t.strip()
            if t:
                counts[t] = counts.get(t, 0) + 1
    taglist = sorted(counts.items(), key=lambda kv: -kv[1])
    return render_template("tags.html", active_nav="tags", tags=taglist)


@bp.route("/users")
def users():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, username, display_name, title, department FROM users ORDER BY id"
            )
            rows = cur.fetchall()
    finally:
        conn.close()
    trace.record_query(
        "SELECT id, username, display_name, title, department FROM users ORDER BY id", rows)
    return render_template("users.html", active_nav="users", people=rows)


@bp.route("/tags/<path:name>")
def tag_filter(name):
    """Questions carrying a given tag -- makes the tag links actually filter."""
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, title, body, author, tags, score, created_at FROM questions "
                "WHERE FIND_IN_SET(%s, REPLACE(tags, ' ', '')) > 0 "
                "ORDER BY score DESC LIMIT 100",
                (name,),
            )
            results = cur.fetchall()
    finally:
        conn.close()
    trace.record_query(
        "SELECT ... FROM questions WHERE tags LIKE %s  -- tag filter (parameterized)", results)
    return render_template("search.html", active_nav="tags", term="#" + name,
                           results=results, impl="tag", executed_sql=None)


@bp.route("/users/<username>")
def user_profile(username):
    """Public profile for one user: their info, questions, and answers."""
    conn = get_conn()
    person, qs, ans = None, [], []
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, username, display_name, title, department, bio, homepage, "
                "reputation, created_at FROM users WHERE username = %s",
                (username,),
            )
            person = cur.fetchone()
            if person:
                cur.execute(
                    "SELECT id, title, score, created_at FROM questions "
                    "WHERE author = %s ORDER BY created_at DESC LIMIT 50",
                    (username,),
                )
                qs = cur.fetchall()
                cur.execute(
                    "SELECT id, question_id, body, score, accepted, created_at FROM answers "
                    "WHERE author = %s ORDER BY created_at DESC LIMIT 50",
                    (username,),
                )
                ans = cur.fetchall()
    finally:
        conn.close()
    trace.record_query(
        "SELECT ... FROM users WHERE username = %s  -- profile (parameterized)",
        [person] if person else [])
    status = 200 if person else 404
    return render_template("user_profile.html", active_nav="users",
                           person=person, questions=qs, answers=ans), status


@bp.route("/search")
def search():
    raw_term = request.args.get("q", "")

    if request.args.get("split") == "on":
        raw_term = "".join(request.args.getlist("q"))


    impl = resolve("SQL_IMPL", request.args, Config.SQL_IMPL)
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    serversan = request.args.get("serversan", "off").strip().lower()
    id_expr = request.args.get("id")
    sort = request.args.get("sort")

    # Extra-decode toggle: Werkzeug already decoded the query string once. The WAF
    # (Coraza/CRS) normalizes TWO layers, so to slip past it the app must decode one
    # layer MORE than the WAF -- decode=triple (two extra unquotes) does that for a
    # triple-encoded payload, while decode=double (one extra) is still matched by the
    # WAF. The benign twin sets the same value, so the request bytes stay identical.
    for _ in range(DECODE_EXTRA.get(resolve("DECODE", request.args, Config.DECODE), 0)):
        raw_term = unquote(raw_term)

    # Charset-confusion path: needs the RAW request bytes (Flask already mangled
    # the 0xbf lead byte in raw_term) and its own GBK-charset connection. Handled
    # before the normal decoded-string flow because it works at the byte level.
    if impl == "gbk":
        conn = get_conn(charset="gbk")
        try:
            results, executed_sql = search_directory_gbk(
                conn, _raw_q_bytes(request.query_string), rasp_mode)
        except RaspBlocked as blocked:
            return _rasp_blocked_page(blocked.verdict)
        finally:
            conn.close()
        trace.record_query(executed_sql, results)
        return render_template("search.html", active_nav="directory",
                               term=raw_term, results=results, impl=impl,
                               executed_sql=executed_sql)

    # Tier 1: server-side sanitization runs on the server (curl cannot skip it).
    term, rejected = purify_server(raw_term, serversan)

    results, executed_sql = [], None
    conn = get_conn()
    try:
        if rejected:
            executed_sql = "(input rejected by server-side allowlist)"
        elif id_expr is not None:
            id_clean, _ = purify_server(id_expr, serversan)
            results, executed_sql = filter_directory_by_id(conn, id_clean, rasp_mode)
        elif sort is not None:
            results, executed_sql = search_directory_param_sorted(conn, term, sort, rasp_mode)
        elif term:
            fn = SEARCH_IMPLS.get(impl, SEARCH_IMPLS["concat"])
            results, executed_sql = fn(conn, term, rasp_mode)
        else:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, title, body, author, tags, score, created_at "
                    "FROM questions ORDER BY score DESC LIMIT 100"
                )
                results = cur.fetchall()
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()

    trace.record_query(executed_sql, results)
    return render_template(
        "search.html",
        active_nav="directory",
        term=raw_term,
        results=results,
        impl=impl,
        executed_sql=executed_sql,
    )

@bp.route("/teamsearch")
def teamsearch():
    """Always-join HPF variant: duplicate ?q= values are ALWAYS concatenated --
    no ?split toggle -- modelling an app that inherently rejoins polluted params.
    The attack is just two q params; nothing in the request signals the rejoin."""
    term = "".join(request.args.getlist("q"))
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    results, executed_sql = [], None
    conn = get_conn()
    try:
        if term:
            results, executed_sql = SEARCH_IMPLS["concat"](conn, term, rasp_mode)
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()
    return render_template("search.html", active_nav="directory",
                        term=term, results=results, impl="teamsearch",
                        executed_sql=executed_sql)