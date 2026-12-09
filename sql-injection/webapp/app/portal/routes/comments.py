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

from ..db import (get_conn, VOTE_TABLES, get_question, list_answers, user_votes,
                  list_comments, insert_answer, get_user_vote, insert_vote,
                  delete_vote, update_vote, bump_score, get_question_author,
                  get_answer_accepted, clear_accepts, set_accepted, insert_comment,
                  notify, user_id_for, log_event)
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
            _, sql = insert_answer(conn, record_id, author, request.form.get("body", ""))
            # Notify the question's author (notifications written by real activity).
            q, _ = get_question_author(conn, record_id)
            if user and q and q.get("author"):
                target = user_id_for(conn, q["author"])
                if target and target != user["id"]:
                    notify(conn, target, "%s answered your question." % author)
                log_event(conn, user["id"], "post_answer", "posted an answer",
                          request.remote_addr)
            trace.record_query(sql, [])
            flash("Answer posted.", "ok")
            return redirect(url_for("comments.record", record_id=record_id))

        question, qsql = get_question(conn, record_id)
        answer_rows, _ = list_answers(conn, record_id)
        if user:   # which way the current user has already voted (for highlighting)
            votes, _ = user_votes(conn, user["id"])
            for v in votes:
                prefix = "q:" if v["target_type"] == "question" else "a:"
                my_votes[prefix + str(v["target_id"])] = v["value"]
        # comment threads for the question and each answer
        ans_ids = [a["id"] for a in answer_rows]
        comment_rows, _ = list_comments(conn, record_id, ans_ids)
        for c in comment_rows:
            key = ("q:" if c["parent_type"] == "question" else "a:") + str(c["parent_id"])
            comments_by.setdefault(key, []).append(c)
    finally:
        conn.close()

    trace.record_query(qsql, [question] if question else [])

    if not question:
        return render_template("record.html", active_nav="directory", question=None,
                               answers=[], is_owner=False, my_votes={}, comments_by={}), 404
    is_owner = bool(user and question["author"] == user["username"])
    return render_template("record.html", active_nav="directory", question=question,
                           answers=answer_rows, is_owner=is_owner, my_votes=my_votes,
                           comments_by=comments_by)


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

    if target_type not in VOTE_TABLES or target_id is None or value not in (1, -1):
        return redirect(url_for("comments.record", record_id=qid))
    if not user:                                   # voting requires an account
        return redirect(url_for("auth.login"))

    table = VOTE_TABLES[target_type]
    tag = " -- user=%s %s #%s" % (user["id"], target_type, target_id)
    conn = get_conn()
    try:
        existing, sql = get_user_vote(conn, user["id"], target_type, target_id)
        trace.record_query(sql + tag, [existing] if existing else [])
        if not existing:
            sql = insert_vote(conn, user["id"], target_type, target_id, value)
            delta = value
            trace.record_query(sql + "  -- cast " + ("+1" if value == 1 else "-1") + " vote", [])
        elif existing["value"] == value:
            sql = delete_vote(conn, existing["id"])
            delta = -value
            trace.record_query(sql + "  -- removed your vote (toggle off)", [])
        else:
            sql = update_vote(conn, existing["id"], value)
            delta = 2 * value
            trace.record_query(sql + "  -- switched to " + ("+1" if value == 1 else "-1"), [])
        sql = bump_score(conn, table, target_id, delta)
        trace.record_query(
            sql + "  -- score " + ("%+d" % delta) + " on " + target_type + " #" + str(target_id), [])
        log_event(conn, user["id"], "vote",
                  "cast a vote on %s #%s" % (target_type, target_id), request.remote_addr)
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
        q, sql = get_question_author(conn, qid)
        trace.record_query(sql, [q] if q else [])
        if not q or q["author"] != user["username"]:   # only the asker may accept
            return redirect(url_for("comments.record", record_id=qid))
        a, _ = get_answer_accepted(conn, answer_id, qid)
        if not a:
            return redirect(url_for("comments.record", record_id=qid))
        trace.record_query(clear_accepts(conn, qid), [])
        if not a["accepted"]:                          # toggle on if it was off
            trace.record_query(set_accepted(conn, answer_id) + " #" + str(answer_id), [])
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
        sql = insert_comment(conn, user["id"] if user else None, author,
                             parent_type, parent_id, body)
    finally:
        conn.close()
    trace.record_query(sql, [])
    return redirect(url_for("comments.record", record_id=qid))
