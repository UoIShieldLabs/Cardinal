"""Authentication -- one of the two DB-reaching SQLi routes.

Login runs the same two-path design as directory search: a concatenated query
(vulnerable to auth-bypass injection) and a parameterized query (safe), chosen
by the SQL_IMPL toggle. The benign twin is a normal username/password; the
attack is an input like  ' OR '1'='1' --  that rewrites the query's structure.
"""
from flask import Blueprint, g, make_response, redirect, render_template, request, url_for

from ..config import Config, resolve
from ..db import get_conn, LOGIN_IMPLS, log_event
from ..rasp import RaspBlocked
from .. import session as sess
from .. import trace

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        # Already signed in? Don't show the (logged-out) login form -- go to the app.
        if (g.get("session") or {}).get("user"):
            return redirect(url_for("core.index"))
        return render_template("login.html", error=None, last_sql=None, signed_in_as=None)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    impl = resolve("SQL_IMPL", request.args, Config.SQL_IMPL)
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    fn = LOGIN_IMPLS.get(impl, LOGIN_IMPLS["concat"])

    conn = get_conn()
    try:
        row, executed_sql = fn(conn, username, password, rasp_mode)
        if row:
            log_event(conn, row["id"], "login", "successful login", request.remote_addr)
    except RaspBlocked as blocked:
        v = blocked.verdict
        return render_template(
            "login.html", signed_in_as=None,
            error="Request blocked by RASP (input altered the query structure).",
            last_sql="intended: " + v.get("intended_shape", "") +
                     "\nfinal:    " + v.get("final_shape", ""),
        ), 403
    finally:
        conn.close()

    trace.record_query(executed_sql, [row] if row else [])

    if not row:
        return render_template("login.html", error="Invalid credentials",
                               last_sql=executed_sql, signed_in_as=None), 401

    sid = sess.new_session({"user": {
        "id": row["id"],
        "username": row["username"],
        "display_name": row.get("display_name"),
    }})
    # Realistic flow: a successful login lands you IN the app, signed in
    # (post/redirect/get). This avoids the confusing state where you stay on the
    # login page and a refresh appears to log you out. The query that authenticated
    # the request -- including a successful auth-bypass (' OR '1'='1' -- ) -- is
    # still visible in the Inspector pane and the DB query log.
    resp = make_response(redirect(url_for("core.index")))
    resp.set_cookie("sid", sid, httponly=True, samesite="Lax")
    return resp


@bp.route("/logout")
def logout():
    sess.destroy_session(g.get("sid"))
    resp = make_response(redirect(url_for("core.index")))
    resp.delete_cookie("sid")
    return resp
