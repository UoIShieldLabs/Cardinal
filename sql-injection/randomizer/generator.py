#!/usr/bin/env python3
"""Cardinal randomizer -- seeded instance generator (M2).

Given a seed, produce two artefacts that together define one instance of the
vulnerable database:

  * a MANIFEST (JSON) mapping each logical table/column to the physical name it
    has in this instance, plus the admin account and an answer key of planted
    secrets. The forum reads the name part of this once at start-up (schema.py);
    the checker/safety-net read the secret part.
  * a REBUILD script (SQL) that drops the database and recreates it under the
    chosen physical names with freshly generated data, including the stored
    procedure re-emitted against the new names.

Everything is a pure function of the seed: the same seed always yields the same
instance (same names, same data, same secrets), so an instructor can reproduce
"instance 4172" to grade it.

Design constraints honoured:
  * FINITE, believable space -- names come from curated per-role pools, never
    gibberish; logical roles are always preserved (there is always a search
    table, a login table, a credentials table with a secret column).
  * The injection surface is UNCHANGED -- the search projection is still the same
    seven logical columns, so UNION payloads still need seven; only the names an
    attacker must discover move.
  * No enforced foreign keys (matches the schema), so tables can be freely renamed.

Usage:
  generator.py --seed 4172 [--manifest shared/schema.json] [--sql shared/rebuild.sql]
  generator.py --seed 4172 --print        # summary to stdout, write nothing
"""
import argparse
import json
import os
import random
import sys

# --------------------------------------------------------------------------
# Pools. Believable alternatives per role; the seed selects one of each.
# --------------------------------------------------------------------------
TABLE_POOLS = {
    "users":       ["users", "members", "people", "accounts", "profiles"],
    "credentials": ["credentials", "logins", "pw_store", "auth", "secret_store"],
    "questions":   ["questions", "threads", "discussions", "posts", "topics"],
    "answers":     ["answers", "replies", "responses", "solutions"],
    "comments":    ["comments", "notes", "remarks", "annotations"],
    "votes":       ["votes", "ratings", "reactions", "ballots"],
    "api_keys":    ["api_keys", "tokens", "access_keys", "service_keys"],
    "settings":    ["settings", "config", "options", "parameters"],
    # Content/activity tables -- every one is wired to a real forum feature
    # (tag catalog, tag filter, activity feed, notifications).
    "tags":           ["tags", "labels", "topics_list", "categories_list"],
    "question_tags":  ["question_tags", "post_labels", "thread_tags", "topic_tags"],
    "audit_log":      ["audit_log", "activity_log", "events", "audit_trail"],
    "notifications":  ["notifications", "alerts", "inbox", "user_messages"],
}

# Per-logical-column name pools. Columns not listed here (primary keys, foreign
# keys, and the polymorphic *_type/*_id columns whose VALUES the app matches on)
# keep their logical name -- that keeps joins and app logic working while the
# descriptive, attack-relevant columns move.
COL_POOLS = {
    "users": {
        "username":     ["username", "handle", "login", "user_name"],
        "email":        ["email", "mail", "email_addr", "contact"],
        "display_name": ["display_name", "full_name", "name", "real_name"],
        "title":        ["title", "role_title", "headline", "position"],
        "department":   ["department", "dept", "team", "division"],
        "bio":          ["bio", "about", "summary", "blurb"],
        "status":       ["status", "watch_tags", "interests", "followed"],
        "homepage":     ["homepage", "website", "url", "profile_url"],
        "reputation":   ["reputation", "rep", "karma", "points"],
        "created_at":   ["created_at", "joined_at", "created", "signup_at"],
    },
    "credentials": {
        "password":     ["password", "secret", "pass_hash", "secret_value", "pw"],
    },
    "questions": {
        "title":        ["title", "subject", "headline", "heading"],
        "body":         ["body", "content", "text", "details"],
        "author":       ["author", "poster", "asked_by", "owner"],
        "tags":         ["tags", "labels", "topics", "categories"],
        "view_count":   ["view_count", "views", "hits", "seen"],
        "score":        ["score", "votes_total", "rating", "points"],
        "created_at":   ["created_at", "posted_at", "created", "asked_at"],
    },
    "answers": {
        "body":         ["body", "content", "text", "answer_text"],
        "author":       ["author", "poster", "answered_by", "owner"],
        "score":        ["score", "votes_total", "rating", "points"],
        "accepted":     ["accepted", "is_accepted", "chosen", "solved"],
        "created_at":   ["created_at", "posted_at", "created", "answered_at"],
    },
    "comments": {
        "author":       ["author", "poster", "commenter", "owner"],
        "body":         ["body", "content", "text", "comment_text"],
        "created_at":   ["created_at", "posted_at", "created", "commented_at"],
    },
    "votes": {
        "value":        ["value", "vote", "weight", "direction"],
        "created_at":   ["created_at", "cast_at", "created", "voted_at"],
    },
    "api_keys": {
        "api_key":      ["api_key", "token", "access_token", "secret_key"],
        "label":        ["label", "name", "description", "purpose"],
    },
    "settings": {
        "name":         ["name", "setting_key", "key_name", "param"],
        "value":        ["value", "setting_value", "val", "data"],
    },
    "tags": {
        "name":         ["name", "tag_name", "label"],
        "description":  ["description", "detail", "about"],
    },
    "audit_log": {
        "action":       ["action", "event", "activity"],
        "detail":       ["detail", "details", "info"],
        "ip_address":   ["ip_address", "ip", "client_ip"],
        "created_at":   ["created_at", "logged_at", "created"],
    },
    "notifications": {
        "message":      ["message", "text", "body"],
        "is_read":      ["is_read", "seen", "read_flag"],
        "created_at":   ["created_at", "sent_at", "created"],
    },
}

# Column order + SQL types per table (logical name -> type). Fixed-name columns
# (not in COL_POOLS) keep their logical name.
SCHEMA = {
    "users": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("username", "VARCHAR(64)"),
        ("email", "VARCHAR(128)"), ("display_name", "VARCHAR(128)"),
        ("title", "VARCHAR(128)"), ("department", "VARCHAR(64)"),
        ("bio", "TEXT"), ("status", "VARCHAR(255)"), ("homepage", "VARCHAR(255)"),
        ("reputation", "INT"), ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
    "credentials": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("password", "VARCHAR(128)"),
    ],
    "questions": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("title", "VARCHAR(256)"), ("body", "TEXT"), ("author", "VARCHAR(64)"),
        ("tags", "VARCHAR(128)"), ("view_count", "INT"), ("score", "INT"),
        ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
    "answers": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("question_id", "INT"),
        ("user_id", "INT"), ("author", "VARCHAR(64)"), ("body", "TEXT"),
        ("score", "INT"), ("accepted", "TINYINT"),
        ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
    "comments": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("author", "VARCHAR(64)"), ("parent_type", "VARCHAR(16)"),
        ("parent_id", "INT"), ("body", "TEXT"),
        ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
    "votes": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("target_type", "VARCHAR(16)"), ("target_id", "INT"),
        ("value", "TINYINT"), ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
    "api_keys": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("api_key", "VARCHAR(128)"), ("label", "VARCHAR(64)"),
    ],
    "settings": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("name", "VARCHAR(64)"),
        ("value", "VARCHAR(255)"),
    ],
    # --- content/activity tables (each wired to a forum feature) ---
    "tags": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("name", "VARCHAR(48)"),
        ("description", "VARCHAR(255)"),
    ],
    "question_tags": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("question_id", "INT"),
        ("tag_id", "INT"),
    ],
    "audit_log": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("action", "VARCHAR(64)"), ("detail", "VARCHAR(255)"),
        ("ip_address", "VARCHAR(45)"), ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
    "notifications": [
        ("id", "INT AUTO_INCREMENT PRIMARY KEY"), ("user_id", "INT"),
        ("message", "VARCHAR(255)"), ("is_read", "TINYINT"),
        ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
    ],
}

# The search projection: still exactly these seven logical columns, so a UNION
# payload still needs seven. (schema.py reads this as search_select.)
SEARCH_SELECT = ["id", "title", "body", "author", "tags", "score", "created_at"]

# --- data pools -----------------------------------------------------------
FIRST = ["Alice", "Bob", "Carol", "Dana", "Elena", "Farid", "Grace", "Hiran",
         "Ivan", "Julia", "Karan", "Lena", "Marco", "Nadia", "Omar", "Priya",
         "Quinn", "Rosa", "Sam", "Tara", "Umar", "Vera", "Wei", "Xena"]
LAST = ["Nguyen", "Carter", "Diaz", "McCoy", "Robles", "Khan", "Owens", "Patel",
        "Ivanov", "Santos", "Mehta", "Berg", "Rossi", "Haddad", "Farooq", "Shah",
        "Lee", "Vargas", "Cole", "Moore", "Aziz", "Petrov", "Chen", "Ford"]
DEPTS = ["Engineering", "Frontend", "Data", "Platform", "Security", "Community",
         "Mobile", "Infrastructure", "QA", "Research"]
ROLE_TITLES = ["Top contributor", "Regular", "Moderator", "Admin", "Maintainer",
               "Contributor", "Core team"]
TAG_POOL = ["sql", "python", "security", "api", "ops", "meta", "database",
            "flask", "docker", "linux", "web", "auth", "crypto", "networking"]
PW_WORDS = ["sunflower", "correct", "horse", "battery", "maple", "harbor",
            "falcon", "cobalt", "ember", "quartz", "willow", "nimbus", "cedar",
            "onyx", "vortex", "lumen", "pike", "ridge", "delta", "zephyr"]
PW_SYMS = ["!", "@", "#", "$", "%", "&", "*"]

# A pool of believable Q&A posts; several are SQL-themed so a plain search for a
# common term still returns results. (title, body, tags)
POSTS = [
    ("How do I prevent SQL injection in a login query?",
     "My login builds the query by hand with string concatenation. What is the correct fix?",
     "sql,security,auth"),
    ("Parameterized queries vs stored procedures for safety",
     "A teammate says CALL on a stored procedure is automatically safe. Is that true?",
     "sql,database,security"),
    ("Why does my ORDER BY clause allow injection?",
     "I parameterize the value but the sort column is concatenated. How do I whitelist it?",
     "sql,database"),
    ("Best way to hash passwords in 2026?",
     "We currently store plaintext (I know). What should we migrate to?",
     "security,crypto,auth"),
    ("Second-order SQL injection explained",
     "Input is stored safely, then re-used unsafely later. How does that happen?",
     "sql,security"),
    ("Flask session cookie keeps resetting",
     "After deploy my users get logged out on refresh. What causes this?",
     "flask,web,auth"),
    ("How to rate-limit an API endpoint?",
     "We are getting hammered by one client. What is a clean approach?",
     "api,ops,web"),
    ("Docker container cannot reach the database",
     "Connection refused from the app container to MariaDB. Networking help?",
     "docker,database,networking"),
    ("UNION-based extraction: matching column counts",
     "My UNION SELECT errors out. How do I find the right number of columns?",
     "sql,security"),
    ("Charset confusion and GBK injection",
     "I read that a naive escaper breaks under GBK. Can someone explain the lead byte?",
     "sql,security,crypto"),
    ("Blind boolean injection without output",
     "No data is reflected, only a different page. How do I extract a value bit by bit?",
     "sql,security"),
    ("What is a RASP and does it stop SQLi?",
     "Considering a runtime guard at the query call. Does it catch structural changes?",
     "security,ops,database"),
    ("Linux egress filtering for a lab host",
     "I want to block all outbound except DNS. What iptables rules do I need?",
     "linux,networking,ops"),
    ("Designing a believable test schema",
     "Building a training range. How many tables is realistic without being noise?",
     "database,meta"),
    ("How do API keys leak through error messages?",
     "A stack trace printed a secret. How should keys be stored and masked?",
     "api,security"),
    ("Redis as a session store: pros and cons",
     "We serialize session blobs into Redis. Any pitfalls with pickle?",
     "ops,web,security"),
]
ANSWER_BODIES = [
    "Use bound parameters so the value can never change the query's structure.",
    "Whitelist identifiers against a fixed allow-list; never concatenate them.",
    "A stored procedure that does CONCAT + PREPARE is just as injectable.",
    "Find the column count with ORDER BY n until it errors, then UNION SELECT.",
    "Store a slow salted hash (argon2/bcrypt), never plaintext.",
    "The escaper walks raw bytes and the charset disagrees on boundaries.",
    "Compare a true vs false condition and watch the response differ.",
    "Move the secret to its own table and join it only where needed.",
    "Check that your reverse proxy forwards the real client IP.",
    "Pin an exact dependency version and rebuild the image.",
]
COMMENT_BODIES = [
    "Great question, I hit this last week.",
    "Can you post the exact error?",
    "This fixed it for me, thanks.",
    "+1, same setup here.",
    "See the accepted answer below.",
    "Works, but watch the edge case with empty input.",
]


def _choose_names(rng):
    """Pick physical table names (unique) and per-table column names (unique
    within the table). Fixed-name columns keep their logical name."""
    tables, used = {}, set()
    for logical, pool in TABLE_POOLS.items():
        options = [n for n in pool if n not in used] or pool
        name = rng.choice(options)
        used.add(name)
        tables[logical] = name

    cols = {}
    for logical, columns in SCHEMA.items():
        pools = COL_POOLS.get(logical, {})
        chosen, used_c = {}, set()
        for col, _type in columns:
            if col in pools:
                options = [n for n in pools[col] if n not in used_c] or pools[col]
                phys = rng.choice(options)
            else:
                phys = col            # id / FK / polymorphic columns stay fixed
            used_c.add(phys)
            chosen[col] = phys
        cols[logical] = chosen
    return tables, cols


def _gen_password(rng, strong=False):
    if strong:
        return "%s%s%s%d" % (rng.choice(PW_WORDS).capitalize(), rng.choice(PW_SYMS),
                             rng.choice(PW_WORDS).capitalize(), rng.randint(2025, 2030))
    return "%s%s%d" % (rng.choice(PW_WORDS), rng.choice(PW_WORDS), rng.randint(10, 99))


def _hextoken(rng, n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _gen_data(rng, n_users=8, n_questions=14):
    """Generate the instance's data (pure function of rng)."""
    users, usernames = [], set()
    for i in range(n_users):
        f, l = rng.choice(FIRST), rng.choice(LAST)
        base = (f[0] + l).lower()
        uname = base
        k = 1
        while uname in usernames:
            k += 1
            uname = base + str(k)
        usernames.add(uname)
        users.append({
            "id": i + 1, "username": uname,
            "email": "%s@intranet.local" % uname,
            "display_name": "%s %s" % (f, l),
            "title": rng.choice(ROLE_TITLES), "department": rng.choice(DEPTS),
            "bio": rng.choice(["Backend dev.", "Frontend, mostly.", "DBA and SQL answerer.",
                               "Pentester.", "Docs and moderation.", "Mobile + APIs.",
                               "ML + data pipelines.", "Site reliability."]),
            "status": rng.choice(TAG_POOL), "homepage": "https://intranet.local/~%s" % uname,
            "reputation": rng.randint(120, 13000),
        })
    admin = rng.choice(users)
    admin["title"] = "Admin"

    creds = []
    for u in users:
        creds.append({"user_id": u["id"],
                      "password": _gen_password(rng, strong=(u is admin))})

    posts = rng.sample(POSTS, min(n_questions, len(POSTS)))
    questions = []
    for i, (title, body, tags) in enumerate(posts):
        qu = rng.choice(users)
        questions.append({
            "id": i + 1, "user_id": qu["id"], "title": title, "body": body,
            "author": qu["username"], "tags": tags,
            "view_count": rng.randint(5, 900), "score": rng.randint(-2, 60),
        })

    answers = []
    aid = 0
    for q in questions:
        for _ in range(rng.randint(0, 3)):
            aid += 1
            au = rng.choice(users)
            answers.append({
                "id": aid, "question_id": q["id"], "user_id": au["id"],
                "author": au["username"], "body": rng.choice(ANSWER_BODIES),
                "score": rng.randint(-1, 40),
                "accepted": 0,
            })
        # maybe accept one answer of this question
        mine = [a for a in answers if a["question_id"] == q["id"]]
        if mine and rng.random() < 0.5:
            rng.choice(mine)["accepted"] = 1

    comments = []
    cid = 0
    for q in questions:
        for _ in range(rng.randint(0, 2)):
            cid += 1
            comments.append({
                "id": cid, "user_id": rng.choice(users)["id"],
                "author": rng.choice(users)["username"], "parent_type": "question",
                "parent_id": q["id"], "body": rng.choice(COMMENT_BODIES),
            })
    for a in answers:
        if rng.random() < 0.3:
            cid += 1
            comments.append({
                "id": cid, "user_id": rng.choice(users)["id"],
                "author": rng.choice(users)["username"], "parent_type": "answer",
                "parent_id": a["id"], "body": rng.choice(COMMENT_BODIES),
            })

    votes = []
    vid = 0
    for q in questions:
        for _ in range(rng.randint(0, 2)):
            vid += 1
            votes.append({"id": vid, "user_id": rng.choice(users)["id"],
                          "target_type": "question", "target_id": q["id"],
                          "value": rng.choice([1, -1])})

    api_keys = []
    key_owners = rng.sample(users, min(3, len(users)))
    labels = ["production billing", "analytics read-only", "mobile app", "ci pipeline"]
    for i, u in enumerate(key_owners):
        api_keys.append({"id": i + 1, "user_id": u["id"],
                         "api_key": "ckey_%s_%s" % (rng.choice(["prod", "rdonly", "mobile", "ci"]),
                                                    _hextoken(rng, 20)),
                         "label": labels[i % len(labels)]})

    flag = "CARDINAL{%s}" % _hextoken(rng, 16)
    smtp_pw = "%s%s%d$relay" % (rng.choice(PW_WORDS).capitalize(), rng.choice(PW_SYMS),
                                rng.randint(2025, 2030))
    settings = [
        {"name": "site_name", "value": "DevForum"},
        {"name": "registration_open", "value": "true"},
        {"name": "smtp_host", "value": "smtp.intranet.local"},
        {"name": "smtp_user", "value": "noreply@intranet.local"},
        {"name": "smtp_password", "value": smtp_pw},
        {"name": "maintenance_flag", "value": flag},
    ]

    # --- content/activity tables (each wired to a forum feature) ---
    tag_names = []
    for q in questions:
        for t in q["tags"].split(","):
            t = t.strip()
            if t and t not in tag_names:
                tag_names.append(t)
    for t in TAG_POOL:
        if t not in tag_names:
            tag_names.append(t)
    tags = [{"id": i + 1, "name": t, "description": "Questions about %s" % t}
            for i, t in enumerate(tag_names)]
    tag_id = {t["name"]: t["id"] for t in tags}
    question_tags, qtid = [], 0
    for q in questions:
        for t in q["tags"].split(","):
            t = t.strip()
            if t in tag_id:
                qtid += 1
                question_tags.append({"id": qtid, "question_id": q["id"], "tag_id": tag_id[t]})

    ACTIONS = [("login", "successful login"), ("post_question", "created a question"),
               ("post_answer", "posted an answer"), ("vote", "cast a vote"),
               ("edit_profile", "updated profile"), ("password_change", "changed password")]
    audit_log = []
    for i in range(rng.randint(5, 9)):
        u = rng.choice(users)
        act, det = rng.choice(ACTIONS)
        audit_log.append({"id": i + 1, "user_id": u["id"], "action": act,
                          "detail": det, "ip_address": "10.4.2.%d" % rng.randint(2, 250)})

    NOTES = ["You have a new answer.", "Your question was upvoted.",
             "A comment was added.", "Your answer was accepted.",
             "Welcome to the forum.", "Password reset requested."]
    notifications = []
    for i in range(rng.randint(5, 9)):
        notifications.append({"id": i + 1, "user_id": rng.choice(users)["id"],
                              "message": rng.choice(NOTES), "is_read": rng.choice([0, 1])})

    return {"users": users, "admin": admin, "credentials": creds,
            "questions": questions, "answers": answers, "comments": comments,
            "votes": votes, "api_keys": api_keys, "settings": settings,
            "tags": tags, "question_tags": question_tags,
            "audit_log": audit_log, "notifications": notifications,
            "flag": flag, "smtp_pw": smtp_pw}


# --- SQL emission ----------------------------------------------------------
def _sql(v):
    """Render a Python value as a SQL literal, escaping quotes and backslashes."""
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v).replace("\\", "\\\\").replace("'", "''")
    return "'" + s + "'"


def _create_table(phys_name, logical, cols):
    lines = []
    for col, ctype in SCHEMA[logical]:
        lines.append("  %s %s" % (cols[logical][col], ctype))
    return "CREATE TABLE %s (\n%s\n);" % (phys_name, ",\n".join(lines))


def _insert(phys_name, logical, cols, rows, fields):
    if not rows:
        return ""
    collist = ", ".join(cols[logical][f] for f in fields)
    vals = []
    for r in rows:
        vals.append("  (" + ", ".join(_sql(r.get(f)) for f in fields) + ")")
    return "INSERT INTO %s (%s) VALUES\n%s;" % (phys_name, collist, ",\n".join(vals))


def emit_sql(tables, cols, data):
    Q, U, C = tables["questions"], tables["users"], tables["credentials"]
    qc = cols["questions"]
    out = []
    out.append("-- Cardinal randomizer rebuild script (generated). Run as root.")
    out.append("SET sql_mode='';")
    out.append("DROP DATABASE IF EXISTS portal;")
    out.append("CREATE DATABASE portal CHARACTER SET utf8mb4;")
    out.append("USE portal;")
    out.append("CREATE USER IF NOT EXISTS 'portal'@'%' IDENTIFIED BY 'portal';")
    out.append("GRANT ALL PRIVILEGES ON portal.* TO 'portal'@'%';")
    out.append("FLUSH PRIVILEGES;")
    out.append("")

    for logical in SCHEMA:
        out.append(_create_table(tables[logical], logical, cols))
    out.append("")

    out.append(_insert(U, "users", cols, data["users"],
               ["id", "username", "email", "display_name", "title", "department",
                "bio", "status", "homepage", "reputation"]))
    out.append(_insert(C, "credentials", cols, data["credentials"],
               ["user_id", "password"]))
    out.append(_insert(Q, "questions", cols, data["questions"],
               ["id", "user_id", "title", "body", "author", "tags", "view_count", "score"]))
    out.append(_insert(tables["answers"], "answers", cols, data["answers"],
               ["id", "question_id", "user_id", "author", "body", "score", "accepted"]))
    out.append(_insert(tables["comments"], "comments", cols, data["comments"],
               ["id", "user_id", "author", "parent_type", "parent_id", "body"]))
    out.append(_insert(tables["votes"], "votes", cols, data["votes"],
               ["id", "user_id", "target_type", "target_id", "value"]))
    out.append(_insert(tables["api_keys"], "api_keys", cols, data["api_keys"],
               ["id", "user_id", "api_key", "label"]))
    out.append(_insert(tables["settings"], "settings", cols, data["settings"],
               ["name", "value"]))
    # content/activity tables
    out.append(_insert(tables["tags"], "tags", cols, data["tags"],
               ["id", "name", "description"]))
    out.append(_insert(tables["question_tags"], "question_tags", cols, data["question_tags"],
               ["id", "question_id", "tag_id"]))
    out.append(_insert(tables["audit_log"], "audit_log", cols, data["audit_log"],
               ["id", "user_id", "action", "detail", "ip_address"]))
    out.append(_insert(tables["notifications"], "notifications", cols, data["notifications"],
               ["id", "user_id", "message", "is_read"]))
    out.append("")

    # Re-emit the dynamic-SQL stored procedure against the new names. The proc
    # still CONCATs its parameter (the Tier-2 injectable sink), unchanged.
    proc = (
        "DELIMITER $$\n"
        "CREATE PROCEDURE search_dir(IN term VARCHAR(256))\n"
        "BEGIN\n"
        "  SET @q = CONCAT(\n"
        "    'SELECT {id},{title},{body},{author},{tags},{score},{created} FROM {qt} ',\n"
        "    'WHERE {title} LIKE ''%', term, '%'' ORDER BY {score} DESC LIMIT 50'\n"
        "  );\n"
        "  PREPARE stmt FROM @q;\n"
        "  EXECUTE stmt;\n"
        "  DEALLOCATE PREPARE stmt;\n"
        "END$$\n"
        "DELIMITER ;"
    ).format(id=qc["id"], title=qc["title"], body=qc["body"], author=qc["author"],
             tags=qc["tags"], score=qc["score"], created=qc["created_at"], qt=Q)
    out.append(proc)
    out.append("")
    return "\n".join(out)


def build(seed):
    rng = random.Random(seed)
    tables, cols = _choose_names(rng)
    data = _gen_data(rng)

    manifest = {
        "seed": seed,
        "tables": {lg: {"name": tables[lg], "cols": cols[lg]}
                   for lg in ["questions", "users", "credentials", "answers",
                              "comments", "votes", "api_keys", "settings",
                              "tags", "question_tags", "audit_log", "notifications"]},
        "search_select": SEARCH_SELECT,
        "admin_user": data["admin"]["username"],
        # Answer key -- read by the checker (M4) and the safety net (M5), never
        # by the forum. Records where each planted secret now lives and its value.
        "secrets": {
            "credentials": {
                "table": tables["credentials"], "password_col": cols["credentials"]["password"],
                "user_table": tables["users"], "username_col": cols["users"]["username"],
                "by_username": {u["username"]: c["password"]
                                for u, c in zip(data["users"], data["credentials"])},
            },
            "api_keys": {
                "table": tables["api_keys"], "key_col": cols["api_keys"]["api_key"],
                "values": [k["api_key"] for k in data["api_keys"]],
            },
            "settings": {
                "table": tables["settings"], "name_col": cols["settings"]["name"],
                "value_col": cols["settings"]["value"],
                "smtp_password": data["smtp_pw"], "flag": data["flag"],
            },
        },
    }
    return manifest, emit_sql(tables, cols, data)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Cardinal randomizer -- seeded generator")
    ap.add_argument("--seed", type=int, default=None,
                    help="instance seed (default: random; printed so it can be reproduced)")
    ap.add_argument("--manifest", default="shared/schema.json", help="manifest output path")
    ap.add_argument("--sql", default="shared/rebuild.sql", help="rebuild SQL output path")
    ap.add_argument("--print", dest="show", action="store_true",
                    help="print a summary to stdout and write nothing")
    args = ap.parse_args(argv)

    seed = args.seed if args.seed is not None else random.randrange(1, 10_000)
    manifest, sql = build(seed)

    if args.show:
        print(json.dumps(manifest, indent=2))
        return 0

    for path in (args.manifest, args.sql):
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
    with open(args.manifest, "w") as fh:
        json.dump(manifest, fh, indent=2)
    with open(args.sql, "w") as fh:
        fh.write(sql)

    s = manifest["secrets"]
    sys.stderr.write(
        "seed %d -> %s\n  tables: %s\n  admin: %s\n  flag: %s\n  manifest: %s\n  sql: %s\n" % (
            seed, "instance generated",
            ", ".join("%s=%s" % (k, v["name"]) for k, v in manifest["tables"].items()),
            manifest["admin_user"], s["settings"]["flag"], args.manifest, args.sql))
    print(seed)        # stdout = the seed, so callers can capture it
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
