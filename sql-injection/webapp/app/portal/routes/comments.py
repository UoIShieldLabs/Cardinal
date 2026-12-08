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
    user = (g.get("session") or {}).get("user")
    my_votes = {}
    comments_by = {}
    conn = get_conn()
    try:
        if request.method == "POST":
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
                "SELECT id, author, body, score, accepted, created_at FROM answers "
                "WHERE question_id=%s ORDER BY accepted DESC, score DESC, created_at",
                (record_id,),
            )
            answer_rows = cur.fetchall()
            if user:   # which way the current user has already voted (for highlighting)
                cur.execute(
                    "SELECT target_type, target_id, value FROM votes WHERE user_id=%s",
                    (user["id"],))
                for v in cur.fetchall():
                    prefix = "q:" if v["target_type"] == "question" else "a:"
                    my_votes[prefix + str(v["target_id"])] = v["value"]
            # comment threads for the question and each answer
            ans_ids = [a["id"] for a in answer_rows]
            cur.execute(
                "SELECT author, body, parent_type, parent_id, created_at FROM comments "
                "WHERE (parent_type='question' AND parent_id=%s) "
                "OR (parent_type='answer' AND parent_id IN %s) ORDER BY created_at",
                (record_id, tuple(ans_ids) if ans_ids else (0,)),
            )
            for c in cur.fetchall():
                key = ("q:" if c["parent_type"] == "question" else "a:") + str(c["parent_id"])
                comments_by.setdefault(key, []).append(c)
    finally:
        conn.close()

    trace.record_query(
        "SELECT id, title, body, author, tags, score, created_at FROM questions WHERE id=%s",
        [question] if question else [])

    if not question:
        return render_template("record.html", active_nav="directory", question=None,
                               answers=[], is_owner=False, my_votes={}, comments_by={}), 404
    is_owner = bool(user and question["author"] == user["username"])
    return render_template("record.html", active_nav="directory", question=question,
                           answers=answer_rows, is_owner=is_owner, my_votes=my_votes,
                           comments_by=comments_by)


# Target tables keyed by vote target_type (fixed whitelist -- never user input).
_VOTE_TABLES = {"question": "questions", "answer": "answers"}


@bp.route("/vote", methods=["POST"])
def vote():
    """Record an up/down vote and keep the post's score in sync.

    One vote per user per post: a repeat of the same direction toggles it off, the
    opposite direction switches it. All writes are parameterized (this is real app
    functionality, not an injection sink)."""
    user = (g.get("session") or {}).get("user")
    target_type = request.form.get("target_type", "")
    target_id = request.form.get("target_id", type=int)
    value = request.form.get("value", type=int)
    qid = request.form.get("qid", type=int) or target_id

    if target_type not in _VOTE_TABLES or target_id is None or value not in (1, -1):
        return redirect(url_for("comments.record", record_id=qid))
    if not user:                                   # voting requires an account
        return redirect(url_for("auth.login"))

    table = _VOTE_TABLES[target_type]
    tag = " -- user=%s %s #%s" % (user["id"], target_type, target_id)
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, value FROM votes "
                "WHERE user_id=%s AND target_type=%s AND target_id=%s",
                (user["id"], target_type, target_id),
            )
            existing = cur.fetchone()
            trace.record_query(
                "SELECT id, value FROM votes "
                "WHERE user_id=%s AND target_type=%s AND target_id=%s" + tag,
                [existing] if existing else [])
            if not existing:
                cur.execute(
                    "INSERT INTO votes (user_id, target_type, target_id, value) "
                    "VALUES (%s, %s, %s, %s)",
                    (user["id"], target_type, target_id, value),
                )
                delta = value
                trace.record_query(
                    "INSERT INTO votes (user_id, target_type, target_id, value) "
                    "VALUES (%s, %s, %s, %s)  -- cast " + ("+1" if value == 1 else "-1") + " vote", [])
            elif existing["value"] == value:
                cur.execute("DELETE FROM votes WHERE id=%s", (existing["id"],))
                delta = -value
                trace.record_query("DELETE FROM votes WHERE id=%s  -- removed your vote (toggle off)", [])
            else:
                cur.execute("UPDATE votes SET value=%s WHERE id=%s", (value, existing["id"]))
                delta = 2 * value
                trace.record_query(
                    "UPDATE votes SET value=%s WHERE id=%s  -- switched to " + ("+1" if value == 1 else "-1"), [])
            cur.execute(
                "UPDATE " + table + " SET score = score + %s WHERE id=%s",
                (delta, target_id),
            )
            trace.record_query(
                "UPDATE " + table + " SET score = score + %s WHERE id=%s"
                "  -- score " + ("%+d" % delta) + " on " + target_type + " #" + str(target_id), [])
    finally:
        conn.close()
    return redirect(url_for("comments.record", record_id=qid))


@bp.route("/accept", methods=["POST"])
def accept():
    """The question's author marks (or unmarks) an answer as accepted. At most one
    accepted answer per question. All writes parameterized."""
    user = (g.get("session") or {}).get("user")
    answer_id = request.form.get("answer_id", type=int)
    qid = request.form.get("qid", type=int)
    if not user or answer_id is None or qid is None:
        return redirect(url_for("comments.record", record_id=qid or 0))
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT author FROM questions WHERE id=%s", (qid,))
            q = cur.fetchone()
            trace.record_query(
                "SELECT author FROM questions WHERE id=%s  -- ownership check", [q] if q else [])
            if not q or q["author"] != user["username"]:   # only the asker may accept
                return redirect(url_for("comments.record", record_id=qid))
            cur.execute("SELECT accepted FROM answers WHERE id=%s AND question_id=%s",
                        (answer_id, qid))
            a = cur.fetchone()
            if not a:
                return redirect(url_for("comments.record", record_id=qid))
            cur.execute("UPDATE answers SET accepted=0 WHERE question_id=%s", (qid,))
            trace.record_query(
                "UPDATE answers SET accepted=0 WHERE question_id=%s  -- clear previous accept", [])
            if not a["accepted"]:                          # toggle on if it was off
                cur.execute("UPDATE answers SET accepted=1 WHERE id=%s", (answer_id,))
                trace.record_query(
                    "UPDATE answers SET accepted=1 WHERE id=%s  -- accept answer #" + str(answer_id), [])
    finally:
        conn.close()
    return redirect(url_for("comments.record", record_id=qid))


@bp.route("/comment", methods=["POST"])
def comment():
    """Add a short comment under a question or answer. Stored via a parameterized
    insert; render-time encoding decides XSS safety (same model as answers)."""
    user = (g.get("session") or {}).get("user")
    parent_type = request.form.get("parent_type", "")
    parent_id = request.form.get("parent_id", type=int)
    qid = request.form.get("qid", type=int)
    body = request.form.get("body", "").strip()
    if parent_type not in ("question", "answer") or parent_id is None or qid is None or not body:
        return redirect(url_for("comments.record", record_id=qid or 0))
    author = user["username"] if user else "anonymous"
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO comments (user_id, author, parent_type, parent_id, body) "
                "VALUES (%s, %s, %s, %s, %s)",
                (user["id"] if user else None, author, parent_type, parent_id, body),
            )
    finally:
        conn.close()
    trace.record_query(
        "INSERT INTO comments (user_id, author, parent_type, parent_id, body) "
        "VALUES (%s, %s, %s, %s, %s)  -- comment (parameterized)", [])
    return redirect(url_for("comments.record", record_id=qid))
