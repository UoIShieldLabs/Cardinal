"""Control-plane store (P2) — students and sessions.

SQLite (stdlib) so the control container needs no extra deps. Holds the
predetermined student roster and the sessions bound to them. Identity lives at
the student level; a student may have several sessions, all rolling up to them.
Labs/submissions tables come in later milestones (P4/P5).
"""
import contextlib
import os
import secrets
import sqlite3
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("CARDINAL_CONTROL_DB") or os.path.join(HERE, "state", "control.db")

# The predetermined roster (interim: select-identity, no auth yet).
SEED_STUDENTS = [
    ("alice", "Alice Carter"),
    ("ben", "Ben Diaz"),
    ("chloe", "Chloe Park"),
    ("deepa", "Deepa Rao"),
    ("evan", "Evan Li"),
]


@contextlib.contextmanager
def _db():
    """A SQLite connection that is committed on success and ALWAYS closed.
    (sqlite3's own `with conn` commits but never closes, which leaks file
    descriptors across requests -- the cause of 'too many open files'.)"""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL")
        yield c
        c.commit()
    finally:
        c.close()


def init():
    with _db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS students(
            id TEXT PRIMARY KEY, display_name TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(
            sid TEXT PRIMARY KEY, student_id TEXT NOT NULL,
            created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
            lab_id TEXT);
        CREATE TABLE IF NOT EXISTS labs(
            lab_id TEXT PRIMARY KEY, student_id TEXT UNIQUE NOT NULL,
            url TEXT NOT NULL, seed TEXT, status TEXT NOT NULL,
            created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS submissions(
            sub_id TEXT PRIMARY KEY, student_id TEXT NOT NULL, session_id TEXT,
            lab_id TEXT, seed TEXT, submitted_at INTEGER NOT NULL,
            snapshot_path TEXT, verdicts_json TEXT NOT NULL);
        """)
        if not c.execute("SELECT 1 FROM students LIMIT 1").fetchone():
            c.executemany("INSERT INTO students(id, display_name) VALUES (?,?)", SEED_STUDENTS)


def list_students():
    with _db() as c:
        return [dict(r) for r in c.execute("SELECT id, display_name FROM students ORDER BY display_name")]


def get_student(student_id):
    with _db() as c:
        r = c.execute("SELECT id, display_name FROM students WHERE id=?", (student_id,)).fetchone()
        return dict(r) if r else None


def create_session(student_id):
    sid = "s-" + secrets.token_hex(4)
    now = int(time.time())
    with _db() as c:
        c.execute("INSERT INTO sessions(sid, student_id, created_at, last_seen) VALUES (?,?,?,?)",
                  (sid, student_id, now, now))
    return sid


def get_session(sid):
    """Return the session joined to its student (and touch last_seen), or None."""
    if not sid:
        return None
    with _db() as c:
        r = c.execute("""SELECT s.sid, s.student_id, s.created_at, s.last_seen, s.lab_id,
                                st.display_name
                         FROM sessions s JOIN students st ON st.id = s.student_id
                         WHERE s.sid=?""", (sid,)).fetchone()
        if not r:
            return None
        c.execute("UPDATE sessions SET last_seen=? WHERE sid=?", (int(time.time()), sid))
        return dict(r)


def sessions_for_student(student_id):
    with _db() as c:
        return [dict(r) for r in c.execute(
            "SELECT sid, created_at, last_seen, lab_id FROM sessions WHERE student_id=? "
            "ORDER BY created_at DESC", (student_id,))]


def end_session(sid):
    with _db() as c:
        c.execute("DELETE FROM sessions WHERE sid=?", (sid,))


# --- labs (one per student) -------------------------------------------------
def get_lab_for_student(student_id):
    with _db() as c:
        r = c.execute("SELECT lab_id, student_id, url, seed, status, created_at "
                      "FROM labs WHERE student_id=?", (student_id,)).fetchone()
        return dict(r) if r else None


def record_lab(lab_id, student_id, url, seed, status="running"):
    with _db() as c:
        c.execute("INSERT OR REPLACE INTO labs(lab_id, student_id, url, seed, status, created_at) "
                  "VALUES (?,?,?,?,?,?)", (lab_id, student_id, url, str(seed), status, int(time.time())))


def remove_lab(student_id):
    with _db() as c:
        c.execute("DELETE FROM labs WHERE student_id=?", (student_id,))


def list_labs():
    with _db() as c:
        return [dict(r) for r in c.execute(
            "SELECT lab_id, student_id, url, seed, status, created_at FROM labs ORDER BY created_at")]


# --- submissions ------------------------------------------------------------
def record_submission(student_id, session_id, lab_id, seed, snapshot_path, verdicts):
    import json as _json
    sub_id = "sub-" + secrets.token_hex(4)
    with _db() as c:
        c.execute("INSERT INTO submissions(sub_id, student_id, session_id, lab_id, seed, "
                  "submitted_at, snapshot_path, verdicts_json) VALUES (?,?,?,?,?,?,?,?)",
                  (sub_id, student_id, session_id, lab_id, str(seed), int(time.time()),
                   snapshot_path, _json.dumps(verdicts)))
    return sub_id


def submissions_for_student(student_id):
    import json as _json
    with _db() as c:
        rows = c.execute("SELECT * FROM submissions WHERE student_id=? ORDER BY submitted_at DESC",
                         (student_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["verdicts"] = _json.loads(d.pop("verdicts_json"))
        out.append(d)
    return out


def all_submissions():
    import json as _json
    with _db() as c:
        rows = c.execute("SELECT * FROM submissions ORDER BY submitted_at DESC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["verdicts"] = _json.loads(d.pop("verdicts_json"))
        out.append(d)
    return out
