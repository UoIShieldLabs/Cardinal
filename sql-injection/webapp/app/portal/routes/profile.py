"""Own-profile view/edit -- a stored-XSS surface across every context.

Profile fields are written by the user and later rendered back into the page in
different sinks: the bio into an HTML text node, the display name into an
attribute, a status string into an inline <script>, and a homepage into a URL.
A payload stored in one field is inert or executable depending purely on which
sink renders it -- the context, not the bytes, decides.
"""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from ..db import (get_conn, update_profile, get_profile_self,
                  list_api_keys, list_notifications)
from ..config import Config, resolve
from ..rasp import RaspBlocked
from .. import trace

bp = Blueprint("profile", __name__)


def _require_user():
    return g.get("session", {}).get("user")


@bp.route("/profile", methods=["GET", "POST"])
def profile():
    user = _require_user()
    if not user:
        return redirect(url_for("auth.login"))

    conn = get_conn()
    try:
        if request.method == "POST":
            # Stored as-is: no server-side sanitisation. The XSS_ENCODING toggle
            # governs safety at *render* time, per sink, not at storage time.
            update_profile(conn, user["id"],
                           request.form.get("display_name", ""),
                           request.form.get("bio", ""),
                           request.form.get("status", ""),
                           request.form.get("homepage", ""))
            flash("Profile saved.", "ok")
            return redirect(url_for("profile.profile"))

        row, _ = get_profile_self(conn, user["id"])
    finally:
        conn.close()

    return render_template("profile.html", active_nav="profile", profile=row)


@bp.route("/keys")
def keys():
    """Developer API keys for the signed-in user. The optional ?label= filter is
    concatenated, so `' OR '1'='1` escapes the user_id scope and dumps everyone's
    keys -- an access-control bypass through SQL injection."""
    user = _require_user()
    if not user:
        return redirect(url_for("auth.login"))
    label = request.args.get("label")
    rasp_mode = resolve("RASP_MODE", request.args, Config.RASP_MODE)
    conn = get_conn()
    try:
        rows, sql = list_api_keys(conn, user["id"], label, rasp_mode)
    except RaspBlocked as blocked:
        return render_template("keys.html", active_nav="keys", keys=[],
                               label=label or "", executed_sql="[RASP] blocked"), 403
    finally:
        conn.close()
    trace.record_query(sql, rows)
    return render_template("keys.html", active_nav="keys", keys=rows,
                           label=label or "", executed_sql=sql)


@bp.route("/notifications")
def notifications():
    """The signed-in user's notifications (parameterized read; messages are a
    stored-XSS surface at render time, like answers and comments)."""
    user = _require_user()
    if not user:
        return redirect(url_for("auth.login"))
    conn = get_conn()
    try:
        rows, sql = list_notifications(conn, user["id"])
    finally:
        conn.close()
    trace.record_query(sql, rows)
    return render_template("notifications.html", active_nav="notifications", items=rows)
