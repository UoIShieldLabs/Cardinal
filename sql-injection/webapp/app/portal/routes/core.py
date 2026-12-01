"""Landing page, dashboard, health check, and the toggle-state endpoint."""
from flask import Blueprint, g, redirect, render_template, request, url_for

from ..config import Config, TOGGLES, resolve
from ..db import get_conn

bp = Blueprint("core", __name__)


@bp.route("/")
def index():
    if g.get("session", {}).get("user"):
        return redirect(url_for("directory.search"))
    return render_template("index.html")


@bp.route("/dashboard")
def dashboard():
    # No separate dashboard on a Q&A board -- the question list is the home page.
    return redirect(url_for("directory.search"))


@bp.route("/healthz")
def healthz():
    return {"status": "ok"}


@bp.route("/state")
def state():
    """Report the effective attack-surface toggles for this request.

    Useful for the experiment harness to confirm which condition a request ran
    under (defaults, or per-request overrides via ?impl / ?enc / ?deser)."""
    return {
        "sql_impl": resolve("SQL_IMPL", request.args, Config.SQL_IMPL),
        "xss_encoding": resolve("XSS_ENCODING", request.args, Config.XSS_ENCODING),
        "deser_mode": resolve("DESER_MODE", request.args, Config.DESER_MODE),
        "override_args": TOGGLES,
        "authenticated": bool(g.get("session", {}).get("user")),
    }
