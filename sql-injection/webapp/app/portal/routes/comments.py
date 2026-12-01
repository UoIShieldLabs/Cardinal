"""Question detail + answers -- a stored-XSS sink on a shared post.

Any user can post an answer on a question; answer bodies are rendered back to
every viewer, so a payload persisted here executes in another user's session
(stored XSS, as opposed to the reflected echo on /search). On a Q&A board,
answers routinely contain SQL and code as legitimate *content* -- which is
exactly the benign-text-that-looks-malicious case the detection experiments
study. The answer INSERT is parameterized, so the body is inert as SQL; only the
render-time encoding decides XSS safety.

The URL is /questions/<id>; the endpoint name (comments.record) is kept so
existing url_for() references continue to work.
"""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from ..db import get_conn
from .. import trace

bp = Blueprint("comments", __name__)


@bp.route("/questions/<int:record_id>", methods=["GET", "POST"])
def record(record_id):
    conn = get_conn()
    try:
        if request.method == "POST":
            user = g.get("session", {}).get("user")
            author = user["username"] if user else "anonymous"
            # Stored verbatim via a PARAMETERIZED insert; render-time encoding
            # decides XSS safety. The body may be SQL/code -- legitimate on a Q&A
            # board, and inert here because it is bound as data.
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO answers (question_id, author, body) VALUES (%s, %s, %s)",
                    (record_id, author, request.form.get("body", "")),
                )
            trace.record_query(
                "INSERT INTO answers (question_id, author, body) VALUES (%s, %s, %s)  "
                "-- body bound as a parameter (inert)", [])
            flash("Answer posted.", "ok")
            return redirect(url_for("comments.record", record_id=record_id))

        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, title, body, author, tags, score, created_at "
                "FROM questions WHERE id=%s",
                (record_id,),
            )
            question = cur.fetchone()
            cur.execute(
                "SELECT author, body, score, accepted, created_at FROM answers "
                "WHERE question_id=%s ORDER BY accepted DESC, score DESC, created_at",
                (record_id,),
            )
            answer_rows = cur.fetchall()
    finally:
        conn.close()

    trace.record_query(
        "SELECT id, title, body, author, tags, score, created_at FROM questions WHERE id=%s",
        [question] if question else [])

    if not question:
        return render_template("record.html", active_nav="directory",
                               question=None, answers=[]), 404
    return render_template("record.html", active_nav="directory",
                           question=question, answers=answer_rows)
