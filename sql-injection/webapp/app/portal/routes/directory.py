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
                  secondorder_lookup, search_directory_gbk,
                  list_questions, insert_question,
                  list_users, get_profile,
                  questions_by_author, answers_by_author,
                  list_tags, questions_by_tag_id, tag_by_id, tag_id_by_name,
                  link_question_tags, lookup_setting, list_activity, log_event)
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
        status = get_user_status(conn, user["id"])     # the user's STORED followed tags
        if status:
            # Second-order sink: the stored value is re-used here CONCATENATED
            # (unsafe at use, though it was stored safely). The sink only exists
            # once a value has actually been stored -- with nothing stored there is
            # no re-use and no injectable query.
            results, executed_sql = secondorder_lookup(conn, status)
        else:
            results, executed_sql = [], None
    finally:
        conn.close()
    trace.record_query(executed_sql, results)
    return render_template("search.html", active_nav="feed", term="",
                           results=results, impl=("second-order" if status else "feed"),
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
                new_id, sql = insert_question(conn, title, body, user["username"], tags)
                link_question_tags(conn, new_id, tags)       # populate tags/question_tags
                log_event(conn, user["id"], "post_question", "created a question",
                          request.remote_addr)
            finally:
                conn.close()
            trace.record_query(sql, [])
            return redirect(url_for("comments.record", record_id=new_id))
    return render_template("ask.html", active_nav="directory")


@bp.route("/tags")
def tags():
    """Tag catalog, read from the `tags` table (name + description + a count via a
    JOIN on question_tags). The optional ?q= search is a reflected SQLi sink."""
    q = request.args.get("q")
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    conn = get_conn()
    try:
        rows, sql = list_tags(conn, q, rasp_mode)
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()
    trace.record_query(sql, rows)
    return render_template("tags.html", active_nav="tags", tags=rows, q=q or "")


@bp.route("/users")
def users():
    conn = get_conn()
    try:
        rows, sql = list_users(conn)
    finally:
        conn.close()
    trace.record_query(sql, rows)
    return render_template("users.html", active_nav="users", people=rows)


@bp.route("/tags/<path:name>")
def tag_filter(name):
    """Questions carrying a tag, via a JOIN on question_tags. The tag id comes
    from the catalog link (?id=); it is concatenated WITHOUT quotes, so this is a
    numeric-context SQLi sink (the /search?id= twin, on a join)."""
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    tag_id = request.args.get("id")      # numeric sink when present
    id_supplied = tag_id is not None
    conn = get_conn()
    try:
        if tag_id is None:               # bare /tags/<name>: resolve id safely
            resolved = tag_id_by_name(conn, name)
            if resolved is None:
                return render_template("search.html", active_nav="tags",
                                       term="#" + name, results=[], impl="tag",
                                       executed_sql=None)
            tag_id = str(resolved)
        results, sql = questions_by_tag_id(conn, tag_id, rasp_mode)
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()
    trace.record_query(sql, results)
    # A bare tag link filters via a safe id lookup -- benign browse, no pane;
    # only the user-supplied ?id= (the numeric sink) surfaces the SQL.
    return render_template("search.html", active_nav="tags", term="#" + name,
                           results=results, impl="tag", executed_sql=(sql if id_supplied else None))


@bp.route("/users/<username>")
def user_profile(username):
    """Public profile for one user: their info, questions, and answers."""
    conn = get_conn()
    person, qs, ans = None, [], []
    try:
        person, sql = get_profile(conn, username)
        if person:
            qs, _ = questions_by_author(conn, username)
            ans, _ = answers_by_author(conn, username)
    finally:
        conn.close()
    trace.record_query(sql + "  -- profile (parameterized)",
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
    listing_sql = None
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
            # Benign default browse (no search term). Trace the query for the
            # Inspector, but DON'T surface the "Query executed" SQL pane -- that
            # pane is for when the user actually searches or attacks, not the
            # plain landing/question list.
            results, listing_sql = list_questions(conn)
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()

    trace.record_query(executed_sql or listing_sql, results)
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


@bp.route("/config")
def config_lookup():
    """Public site-config lookup. ?key= names a setting; it is concatenated into
    the query, so it is a SQLi sink -- a direct path to secret settings (the
    maintenance flag, smtp password) once an attacker guesses or unions the rows."""
    key_arg = request.args.get("key")        # explicit interaction with the lookup
    key = key_arg if key_arg is not None else "site_name"
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    conn = get_conn()
    try:
        rows, sql = lookup_setting(conn, key, rasp_mode)
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()
    trace.record_query(sql, rows)
    # Only show the SQL pane when a key was actually looked up (the sink); the
    # bare /config landing stays benign.
    return render_template("config.html", active_nav="", key=key,
                           rows=rows, executed_sql=(sql if key_arg is not None else None))


@bp.route("/activity")
def activity():
    """Internal STAFF audit log (logins, IPs, votes) -- not a public page. Access
    is gated on a client-controlled `staff` flag, a deliberate BROKEN ACCESS
    CONTROL: a normal user elevates just by flipping the `staff` cookie (or passing
    ?staff=1). Once in, the ?user= filter is a concatenated SQLi sink."""
    if not g.get("is_staff"):
        # Looks protected; the "protection" is the spoofable client flag above.
        return render_template("activity.html", active_nav="", rows=[], user="",
                               executed_sql=None, denied=True), 403
    user = request.args.get("user")
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    conn = get_conn()
    try:
        rows, sql = list_activity(conn, user, rasp_mode=rasp_mode)
    except RaspBlocked as blocked:
        return _rasp_blocked_page(blocked.verdict)
    finally:
        conn.close()
    trace.record_query(sql, rows)
    # The unfiltered log is a plain parameterized join -- no SQL pane; surface it
    # only when the ?user= sink is actually exercised.
    return render_template("activity.html", active_nav="activity", denied=False,
                           rows=rows, user=user or "", executed_sql=(sql if user else None))