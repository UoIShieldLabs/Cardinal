"""Application factory for the Cardinal webapp (system under test).

A small internal staff portal: login, browse/edit your own profile, search a
shared directory, comment on records, import/export settings. Ordinary by
design -- every attack surface is reached through a feature a real user
exercises daily, so attack and benign traffic are indistinguishable at entry.
"""
from flask import Flask, g, request

from .config import Config
from .encoding import make_enc
from . import session as sess
from . import trace


_AVATAR_COLORS = [
    "#3b5bdb", "#0ca678", "#e8590c", "#7048e8", "#c2255c",
    "#1098ad", "#f08c00", "#5c940d", "#d6336c", "#1c7ed6",
]


def _initials(name):
    if not name:
        return "?"
    parts = [p for p in str(name).replace(",", " ").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _avatar_color(name):
    if not name:
        return _AVATAR_COLORS[0]
    return _AVATAR_COLORS[sum(ord(c) for c in str(name)) % len(_AVATAR_COLORS)]


def _site_name():
    """The site name from the `settings` table, shown in the header. Best-effort:
    returns None if the DB is unreachable so page rendering never fails on it."""
    try:
        from .db import get_conn, site_setting
        conn = get_conn()
        try:
            return site_setting(conn, "site_name")
        finally:
            conn.close()
    except Exception:
        return None


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    # Jinja autoescaping is off: the contextual `enc` helper is the single
    # authority on output encoding (see app/encoding.py).
    app.jinja_env.autoescape = False

    from .routes.auth import bp as auth_bp
    from .routes.directory import bp as directory_bp
    from .routes.profile import bp as profile_bp
    from .routes.comments import bp as comments_bp
    from .routes.settings import bp as settings_bp
    from .routes.core import bp as core_bp
    from .routes.api import bp as api_bp
    from .routes.monitor import bp as monitor_bp

    for bp in (core_bp, auth_bp, directory_bp, profile_bp, comments_bp,
               settings_bp, api_bp, monitor_bp):
        app.register_blueprint(bp)

    @app.before_request
    def load_session():
        sid = request.cookies.get("sid")
        g.sid = sid
        g.session = sess.load_session(sid)
        # Per-request, toggle-aware contextual encoder.
        g.enc = make_enc(request.args)
        # Global client-side-sanitization toggle. One app: ?sanitize=on turns on
        # client-side defenses across EVERY form (login, search, profile,
        # comments, settings); ?sanitize=off reverts to the vulnerable app. The
        # choice persists in a cookie so it carries across navigation.
        arg = request.args.get("sanitize")
        if arg is not None:
            g.sanitize_on = (arg == "on")
            g.sanitize_set = arg  # remember to persist in after_request
        else:
            g.sanitize_on = request.cookies.get("sanitize") == "on"

        # Actor identity for logs-first evaluation. The platform router injects
        # X-Cardinal-Student / X-Cardinal-Session on every proxied request and the
        # lab is reachable ONLY through it, so the student cannot forge them --
        # this is the trusted attribution. For a standalone (non-platform) lab we
        # fall back to the self-declared ?who= handle (cookie-persisted).
        student = request.headers.get("X-Cardinal-Student")
        if student:
            g.actor = student.strip()[:64]
            g.actor_session = (request.headers.get("X-Cardinal-Session") or "").strip()[:64]
        else:
            who = request.args.get("who")
            if who is not None:
                g.actor = who.strip()[:64]
                g.actor_set = g.actor
            else:
                g.actor = request.cookies.get("actor")

        # "Staff" role for the internal audit log. BROKEN ACCESS CONTROL on
        # purpose: the app trusts a CLIENT-controlled signal (a `staff` cookie,
        # or ?staff=1), so any user can elevate to staff just by flipping it.
        st = request.args.get("staff")
        if st is not None:
            g.is_staff = (st == "1")
            g.staff_set = st
        else:
            g.is_staff = request.cookies.get("staff") == "1"

    @app.context_processor
    def inject_helpers():
        return {
            "enc": g.get("enc"),
            "current_user": g.get("session", {}).get("user"),
            "initials": _initials,
            "avatar_color": _avatar_color,
            "sanitize_on": g.get("sanitize_on", False),
            "site_name": _site_name(),
        }

    @app.after_request
    def persist_session(resp):
        # Persist the sanitize toggle when it was set via ?sanitize=on|off.
        if g.get("sanitize_set") is not None:
            resp.set_cookie("sanitize", "on" if g.sanitize_on else "off",
                            samesite="Lax")
        if g.get("actor_set") is not None:
            resp.set_cookie("actor", g.actor_set, samesite="Lax")
        # Plant the (spoofable) staff role cookie so it's discoverable in the
        # browser, and persist an explicit ?staff= override.
        if g.get("staff_set") is not None:
            resp.set_cookie("staff", "1" if g.is_staff else "0", samesite="Lax")
        elif request.cookies.get("staff") is None:
            resp.set_cookie("staff", "0", samesite="Lax")
        return resp

    # Inspector: write one request→SQL→output flow record per request.
    app.after_request(trace.after_request)

    return app
