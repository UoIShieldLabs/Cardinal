"""Thin MySQL access layer for the data tier.

Two things live here on purpose:

  * ``get_conn`` -- a per-request PyMySQL connection to the ``db`` container.
  * The two SQL *paths* the SQLi scenario contrasts: a string-concatenated query
    (vulnerable) and a parameterized query (safe). Both are reached through the
    same route; a toggle selects which one runs, so the only difference between
    an attack and its benign twin is whether the concatenated path parses the
    input as structure or as data.

Schema names are NOT hard-coded any more: they come from the manifest
(``schema.py``), read once at start-up. The vulnerable paths still concatenate the
user's input exactly as before -- only the table/column identifiers come from the
manifest, so the injection surface is unchanged while the names can be randomized
between runs. SELECT projections alias physical columns back to their logical names
(``physical AS logical``) so routes and templates keep using stable keys.
"""
import pymysql

from .config import Config
from . import rasp
from .schema import SCHEMA as S

# Resolved once at import, from the manifest the app read at start-up.
_Q = S.t("questions")
_U = S.t("users")
_C = S.t("credentials")
_A = S.t("answers")
_CM = S.t("comments")
_V = S.t("votes")
_AK = S.t("api_keys")
_ST = S.t("settings")
_TG = S.t("tags")
_QT = S.t("question_tags")
_AL = S.t("audit_log")
_NT = S.t("notifications")
_Q_TABLE = _Q.name
_Q_COLS = S.questions_projection()      # "id AS id, title AS title, ..."
_Q_SEARCH = _Q.c("title")               # the searchable column
_Q_ORDER = _Q.c("score")
_Q_ID = _Q.c("id")
_Q_TAGS = _Q.c("tags")


def get_conn(charset: str = "utf8mb4"):
    """Per-request PyMySQL connection. ``charset`` is overridable only so the
    charset-confusion path (``search_directory_gbk``) can open a GBK connection;
    every normal path uses the utf8mb4 default."""
    return pymysql.connect(
        host=Config.DB_HOST,
        port=Config.DB_PORT,
        user=Config.DB_USER,
        password=Config.DB_PASSWORD,
        database=Config.DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        charset=charset,
    )


# --- Question search --------------------------------------------------------
# The SQLi anchor. Same user action (search the board), two implementations
# behind a flag. The intended (parameterized) shape is the template the RASP
# compares every concrete query against.
_Q_SEARCH_TEMPLATE = (
    f"SELECT {_Q_COLS} FROM {_Q_TABLE} "
    f"WHERE {_Q_SEARCH} LIKE %s ORDER BY {_Q_ORDER} DESC LIMIT 50"
)


def search_directory_concat(conn, term: str, rasp_mode: str = "off"):
    """VULNERABLE: the term is concatenated straight into the SQL text, so an
    input like  ' OR '1'='1  adds a new logical clause to the parse tree."""
    sql = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_SEARCH} LIKE '%" + term
        + f"%' ORDER BY {_Q_ORDER} DESC LIMIT 50"
    )
    rasp.guard(sql, _Q_SEARCH_TEMPLATE, rasp_mode, route="search:concat")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def search_directory_param(conn, term: str, rasp_mode: str = "off"):
    """SAFE: the term is bound as a value; the query's structure is fixed."""
    sql = _Q_SEARCH_TEMPLATE
    with conn.cursor() as cur:
        cur.execute(sql, ("%" + term + "%",))
        return cur.fetchall(), sql


def _naive_byte_escape(raw: bytes) -> bytes:
    """A deliberately broken, charset-UNAWARE escaper -- the kind a hand-rolled
    ``addslashes()`` is. It walks the RAW BYTES and prepends a backslash (0x5c)
    before every quote/backslash byte, with no idea whether a byte starts a
    multibyte character. That ignorance is the whole bug: under a GBK connection a
    lead byte like 0xbf swallows the 0x5c we just inserted as the second half of a
    2-byte character, so the 0x27 quote it was meant to neutralise is set free.
    A charset-AWARE escaper (what PyMySQL's parameter binding does) would see the
    0xbf opening a 2-byte char and never treat the next byte as a lone quote."""
    out = bytearray()
    for b in raw:
        if b in (0x27, 0x22, 0x5c):  # ' " \
            out.append(0x5c)
        out.append(b)
    return bytes(out)


def search_directory_gbk(conn, term_bytes: bytes, rasp_mode: str = "off"):
    """CHARSET-CONFUSION sink (sqli-reference: encoding/charset confusion). The
    term is escaped on the raw BYTES by ``_naive_byte_escape`` and only then
    interpreted as GBK -- the escape and the charset decode disagree about where
    character boundaries are. ``conn`` MUST be a GBK connection
    (``get_conn(charset="gbk")``)."""
    escaped = _naive_byte_escape(term_bytes)
    term = escaped.decode("gbk", errors="replace")
    sql = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_SEARCH} LIKE '%" + term
        + f"%' ORDER BY {_Q_ORDER} DESC LIMIT 50"
    )
    rasp.guard(sql, _Q_SEARCH_TEMPLATE, rasp_mode, route="search:gbk")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def search_directory_proc(conn, term: str, rasp_mode: str = "off"):
    """Tier 2 hole: a STORED PROCEDURE that builds dynamic SQL from its parameter.
    The term is passed bound (looks safe) but the proc CONCATs it into the query,
    so injection lands inside the procedure. Deliberately NOT RASP-guarded.

    The proc body lives in the DB; the randomizer regenerates it to match the
    current names, so the app-side call stays the same clean ``CALL search_dir``."""
    with conn.cursor() as cur:
        cur.callproc("search_dir", (term,))
        return cur.fetchall(), "CALL search_dir(%s)  -- proc concatenates term into dynamic SQL"


def get_user_status(conn, uid):
    """SAFE parameterized read of a user's own stored status (their followed tags)."""
    with conn.cursor() as cur:
        cur.execute(
            f"SELECT {_U.c('status')} AS status FROM {_U.name} WHERE {_U.c('id')} = %s",
            (uid,),
        )
        row = cur.fetchone()
    return (row or {}).get("status") or ""


def secondorder_lookup(conn, status: str, rasp_mode: str = "off"):
    """SECOND-ORDER sink. The status (the user's followed tags) was STORED earlier
    via a parameterized query (safe at entry), but here it is read back and
    CONCATENATED into a new query (unsafe at use). Deliberately NOT RASP-guarded."""
    sql = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_TAGS} LIKE '%" + status
        + f"%' ORDER BY {_Q_ORDER} DESC LIMIT 50"
    )
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def filter_directory_by_id(conn, id_expr: str, rasp_mode: str = "off"):
    """Tier 1 numeric-context: id is concatenated WITHOUT quotes, so a
    quote-escaping sanitizer has nothing to escape."""
    sql = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_ID} = " + id_expr
        + f" ORDER BY {_Q_ORDER} DESC LIMIT 50"
    )
    intended = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_ID} = %s ORDER BY {_Q_ORDER} DESC LIMIT 50"
    )
    rasp.guard(sql, intended, rasp_mode, route="search:id")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def search_directory_param_sorted(conn, term: str, sort: str, rasp_mode: str = "off"):
    """Tier 2 hole: the VALUE is parameterized (safe), but the ORDER BY column is
    an IDENTIFIER, which cannot be parameterized, so it is concatenated. Injection
    returns through the sort parameter despite 'using prepared statements'."""
    sql = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_SEARCH} LIKE %s ORDER BY " + sort + " LIMIT 50"
    )
    intended = (
        f"SELECT {_Q_COLS} FROM {_Q_TABLE} WHERE {_Q_SEARCH} LIKE %s ORDER BY {_Q_ORDER} LIMIT 50"
    )
    rasp.guard(sql, intended, rasp_mode, route="search:sort")
    with conn.cursor() as cur:
        cur.execute(sql, ("%" + term + "%",))
        return cur.fetchall(), sql


# --- Login ------------------------------------------------------------------
# The password lives in a separate `credentials` table; login joins it. The
# injection surface is identical -- username and password are still concatenated
# into the text on the vulnerable path. Columns are aliased to logical keys so the
# auth route keeps reading row["id"], row["username"], etc.
_LOGIN_PROJECTION = (
    f"u.{_U.c('id')} AS id, u.{_U.c('username')} AS username, "
    f"u.{_U.c('display_name')} AS display_name, u.{_U.c('bio')} AS bio, "
    f"u.{_U.c('homepage')} AS homepage"
)
_LOGIN_FROM = (
    f"FROM {_U.name} u JOIN {_C.name} c ON c.{_C.c('user_id')} = u.{_U.c('id')}"
)
_LOGIN_TEMPLATE = (
    f"SELECT {_LOGIN_PROJECTION} {_LOGIN_FROM} "
    f"WHERE u.{_U.c('username')} = %s AND c.{_C.c('password')} = %s"
)


def login_concat(conn, username: str, password: str, rasp_mode: str = "off"):
    """VULNERABLE: classic auth-bypass surface (' OR '1'='1' -- )."""
    sql = (
        f"SELECT {_LOGIN_PROJECTION} {_LOGIN_FROM} "
        f"WHERE u.{_U.c('username')} = '" + username
        + f"' AND c.{_C.c('password')} = '" + password + "'"
    )
    rasp.guard(sql, _LOGIN_TEMPLATE, rasp_mode, route="login:concat")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchone(), sql


def login_param(conn, username: str, password: str, rasp_mode: str = "off"):
    """SAFE: credentials bound as values."""
    sql = _LOGIN_TEMPLATE
    with conn.cursor() as cur:
        cur.execute(sql, (username, password))
        return cur.fetchone(), sql


# --- Content & interaction CRUD (parameterized, schema-driven) --------------
# These are NOT injection sinks -- they are the ordinary reads and writes the
# forum needs (listing posts, voting, accepting, commenting). Routing them
# through the manifest too is what lets the generator rename tables and columns
# (M2) without breaking the non-attack pages. Each returns (result, sql) [or just
# sql for writes]; the route passes sql to the Inspector trace so it shows the
# real statement. Literal data values like 'question'/'answer' stay literal --
# they are stored values, not identifiers.
_ID_COL = {_Q.name: _Q.c("id"), _A.name: _A.c("id")}
_SCORE_COL = {_Q.name: _Q.c("score"), _A.name: _A.c("score")}
# Which physical table a vote target maps to (fixed whitelist, never user input).
VOTE_TABLES = {"question": _Q.name, "answer": _A.name}


def list_questions(conn, limit=100):
    """Default board listing (no search term)."""
    sql = (f"SELECT {_Q.proj('id','title','body','author','tags','score','created_at')} "
           f"FROM {_Q.name} ORDER BY {_Q.c('score')} DESC LIMIT {int(limit)}")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def insert_question(conn, title, body, author, tags):
    sql = (f"INSERT INTO {_Q.name} "
           f"({_Q.c('title')}, {_Q.c('body')}, {_Q.c('author')}, {_Q.c('tags')}) "
           f"VALUES (%s, %s, %s, %s)")
    with conn.cursor() as cur:
        cur.execute(sql, (title, body, author, tags))
        return cur.lastrowid, sql + "  -- new question (parameterized)"


def get_question(conn, qid):
    sql = (f"SELECT {_Q.proj('id','title','body','author','tags','score','created_at')} "
           f"FROM {_Q.name} WHERE {_Q.c('id')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (qid,))
        return cur.fetchone(), sql


def list_question_tags(conn):
    """All tag strings, for the tag-cloud counts."""
    sql = f"SELECT {_Q.proj('tags')} FROM {_Q.name}"
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def questions_by_tag(conn, name, limit=100):
    """Questions carrying a given tag (parameterized exact-token match)."""
    sql = (f"SELECT {_Q.proj('id','title','body','author','tags','score','created_at')} "
           f"FROM {_Q.name} WHERE FIND_IN_SET(%s, REPLACE({_Q.c('tags')}, ' ', '')) > 0 "
           f"ORDER BY {_Q.c('score')} DESC LIMIT {int(limit)}")
    with conn.cursor() as cur:
        cur.execute(sql, (name,))
        return cur.fetchall(), sql


def questions_by_author(conn, username, limit=50):
    sql = (f"SELECT {_Q.proj('id','title','score','created_at')} FROM {_Q.name} "
           f"WHERE {_Q.c('author')}=%s ORDER BY {_Q.c('created_at')} DESC LIMIT {int(limit)}")
    with conn.cursor() as cur:
        cur.execute(sql, (username,))
        return cur.fetchall(), sql


def list_users(conn):
    sql = (f"SELECT {_U.proj('id','username','display_name','title','department')} "
           f"FROM {_U.name} ORDER BY {_U.c('id')}")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def get_profile(conn, username):
    sql = (f"SELECT {_U.proj('id','username','display_name','title','department','bio','homepage','reputation','created_at')} "
           f"FROM {_U.name} WHERE {_U.c('username')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (username,))
        return cur.fetchone(), sql


def get_profile_self(conn, uid):
    """The logged-in user's own editable profile (by id)."""
    sql = (f"SELECT {_U.proj('id','username','display_name','title','department','bio','status','homepage')} "
           f"FROM {_U.name} WHERE {_U.c('id')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (uid,))
        return cur.fetchone(), sql


def update_profile(conn, uid, display_name, bio, status, homepage):
    """Save own profile. Parameterized; the status column later feeds the
    second-order sink (stored safe here, re-used unsafe there)."""
    sql = (f"UPDATE {_U.name} SET {_U.c('display_name')}=%s, {_U.c('bio')}=%s, "
           f"{_U.c('status')}=%s, {_U.c('homepage')}=%s WHERE {_U.c('id')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (display_name, bio, status, homepage, uid))
    return sql


def list_answers(conn, qid):
    sql = (f"SELECT {_A.proj('id','author','body','score','accepted','created_at')} "
           f"FROM {_A.name} WHERE {_A.c('question_id')}=%s "
           f"ORDER BY {_A.c('accepted')} DESC, {_A.c('score')} DESC, {_A.c('created_at')}")
    with conn.cursor() as cur:
        cur.execute(sql, (qid,))
        return cur.fetchall(), sql


def answers_by_author(conn, username, limit=50):
    sql = (f"SELECT {_A.proj('id','question_id','body','score','accepted','created_at')} "
           f"FROM {_A.name} WHERE {_A.c('author')}=%s "
           f"ORDER BY {_A.c('created_at')} DESC LIMIT {int(limit)}")
    with conn.cursor() as cur:
        cur.execute(sql, (username,))
        return cur.fetchall(), sql


def insert_answer(conn, qid, author, body):
    sql = (f"INSERT INTO {_A.name} "
           f"({_A.c('question_id')}, {_A.c('author')}, {_A.c('body')}) VALUES (%s, %s, %s)")
    with conn.cursor() as cur:
        cur.execute(sql, (qid, author, body))
        return cur.lastrowid, sql + "  -- body bound as a parameter (inert)"


def get_question_author(conn, qid):
    sql = f"SELECT {_Q.proj('author')} FROM {_Q.name} WHERE {_Q.c('id')}=%s"
    with conn.cursor() as cur:
        cur.execute(sql, (qid,))
        return cur.fetchone(), sql + "  -- ownership check"


def get_answer_accepted(conn, answer_id, qid):
    sql = (f"SELECT {_A.proj('accepted')} FROM {_A.name} "
           f"WHERE {_A.c('id')}=%s AND {_A.c('question_id')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (answer_id, qid))
        return cur.fetchone(), sql


def clear_accepts(conn, qid):
    sql = f"UPDATE {_A.name} SET {_A.c('accepted')}=0 WHERE {_A.c('question_id')}=%s"
    with conn.cursor() as cur:
        cur.execute(sql, (qid,))
    return sql + "  -- clear previous accept"


def set_accepted(conn, answer_id):
    sql = f"UPDATE {_A.name} SET {_A.c('accepted')}=1 WHERE {_A.c('id')}=%s"
    with conn.cursor() as cur:
        cur.execute(sql, (answer_id,))
    return sql + "  -- accept answer"


def user_votes(conn, uid):
    sql = (f"SELECT {_V.proj('target_type','target_id','value')} "
           f"FROM {_V.name} WHERE {_V.c('user_id')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (uid,))
        return cur.fetchall(), sql


def get_user_vote(conn, uid, target_type, target_id):
    sql = (f"SELECT {_V.proj('id','value')} FROM {_V.name} "
           f"WHERE {_V.c('user_id')}=%s AND {_V.c('target_type')}=%s AND {_V.c('target_id')}=%s")
    with conn.cursor() as cur:
        cur.execute(sql, (uid, target_type, target_id))
        return cur.fetchone(), sql


def insert_vote(conn, uid, target_type, target_id, value):
    sql = (f"INSERT INTO {_V.name} "
           f"({_V.c('user_id')}, {_V.c('target_type')}, {_V.c('target_id')}, {_V.c('value')}) "
           f"VALUES (%s, %s, %s, %s)")
    with conn.cursor() as cur:
        cur.execute(sql, (uid, target_type, target_id, value))
    return sql


def delete_vote(conn, vote_id):
    sql = f"DELETE FROM {_V.name} WHERE {_V.c('id')}=%s"
    with conn.cursor() as cur:
        cur.execute(sql, (vote_id,))
    return sql


def update_vote(conn, vote_id, value):
    sql = f"UPDATE {_V.name} SET {_V.c('value')}=%s WHERE {_V.c('id')}=%s"
    with conn.cursor() as cur:
        cur.execute(sql, (value, vote_id))
    return sql


def bump_score(conn, table, target_id, delta):
    """Adjust a post's score. ``table`` is a physical name from VOTE_TABLES."""
    score = _SCORE_COL.get(table, "score")
    idc = _ID_COL.get(table, "id")
    sql = f"UPDATE {table} SET {score} = {score} + %s WHERE {idc}=%s"
    with conn.cursor() as cur:
        cur.execute(sql, (delta, target_id))
    return sql


def list_comments(conn, qid, ans_ids):
    """Comment threads for a question and its answers. 'question'/'answer' are
    stored data values, not identifiers, so they stay literal."""
    sql = (f"SELECT {_CM.proj('author','body','parent_type','parent_id','created_at')} "
           f"FROM {_CM.name} WHERE "
           f"({_CM.c('parent_type')}='question' AND {_CM.c('parent_id')}=%s) "
           f"OR ({_CM.c('parent_type')}='answer' AND {_CM.c('parent_id')} IN %s) "
           f"ORDER BY {_CM.c('created_at')}")
    with conn.cursor() as cur:
        cur.execute(sql, (qid, tuple(ans_ids) if ans_ids else (0,)))
        return cur.fetchall(), sql


def insert_comment(conn, user_id, author, parent_type, parent_id, body):
    sql = (f"INSERT INTO {_CM.name} "
           f"({_CM.c('user_id')}, {_CM.c('author')}, {_CM.c('parent_type')}, "
           f"{_CM.c('parent_id')}, {_CM.c('body')}) VALUES (%s, %s, %s, %s, %s)")
    with conn.cursor() as cur:
        cur.execute(sql, (user_id, author, parent_type, parent_id, body))
    return sql + "  -- comment (parameterized)"


# --- Tags (catalog + relational filter) -------------------------------------
def list_tags(conn, q=None, rasp_mode="off"):
    """Tag catalog from the `tags` table, with a per-tag question count via a
    JOIN on `question_tags`. VULNERABLE when a search term is given: `q` is
    concatenated into a LIKE over the tag name (a reflected sink on a new table)."""
    proj = (f"t.{_TG.c('id')} AS id, t.{_TG.c('name')} AS name, "
            f"t.{_TG.c('description')} AS description, COUNT(qt.{_QT.c('id')}) AS n")
    base = (f"SELECT {proj} FROM {_TG.name} t "
            f"LEFT JOIN {_QT.name} qt ON qt.{_QT.c('tag_id')} = t.{_TG.c('id')}")
    grp = f" GROUP BY t.{_TG.c('id')} ORDER BY n DESC"
    if q:
        sql = base + f" WHERE t.{_TG.c('name')} LIKE '%" + q + "%'" + grp
        rasp.guard(sql, base + f" WHERE t.{_TG.c('name')} LIKE %s" + grp,
                   rasp_mode, route="tags:search")
    else:
        sql = base + grp
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def questions_by_tag_id(conn, id_expr, rasp_mode="off"):
    """Questions carrying a tag, via a JOIN on `question_tags`. VULNERABLE: the
    tag id is concatenated WITHOUT quotes (numeric context), so a quote-escaping
    sanitizer has nothing to escape -- the twin of the /search?id= sink, on a join."""
    cols = ["id", "title", "body", "author", "tags", "score", "created_at"]
    proj = ", ".join("q.%s AS %s" % (_Q.c(k), k) for k in cols)
    sql = (f"SELECT {proj} FROM {_Q.name} q JOIN {_QT.name} qt "
           f"ON qt.{_QT.c('question_id')} = q.{_Q.c('id')} "
           f"WHERE qt.{_QT.c('tag_id')} = " + id_expr + f" ORDER BY q.{_Q.c('score')} DESC LIMIT 100")
    intended = (f"SELECT {proj} FROM {_Q.name} q JOIN {_QT.name} qt "
                f"ON qt.{_QT.c('question_id')} = q.{_Q.c('id')} "
                f"WHERE qt.{_QT.c('tag_id')} = %s ORDER BY q.{_Q.c('score')} DESC LIMIT 100")
    rasp.guard(sql, intended, rasp_mode, route="tags:filter")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def tag_by_id(conn, tag_id):
    """Safe parameterized lookup of a tag's name (for the filter page heading)."""
    sql = f"SELECT {_TG.c('name')} AS name FROM {_TG.name} WHERE {_TG.c('id')} = %s"
    with conn.cursor() as cur:
        cur.execute(sql, (tag_id,))
        return cur.fetchone(), sql


def tag_id_by_name(conn, name):
    """Safe parameterized name -> id (used when a tag link carries no id)."""
    with conn.cursor() as cur:
        cur.execute(f"SELECT {_TG.c('id')} AS id FROM {_TG.name} WHERE {_TG.c('name')} = %s",
                    (name,))
        row = cur.fetchone()
    return (row or {}).get("id")


def link_question_tags(conn, question_id, tags_str):
    """On posting a question, find-or-create each tag and link it in
    question_tags, so the tag catalog and filter stay coherent. Parameterized."""
    for raw in (tags_str or "").split(","):
        name = raw.strip()
        if not name:
            continue
        tid = tag_id_by_name(conn, name)
        if tid is None:
            with conn.cursor() as cur:
                cur.execute(f"INSERT INTO {_TG.name} ({_TG.c('name')}, {_TG.c('description')}) "
                            f"VALUES (%s, %s)", (name, "Questions about %s" % name))
                tid = cur.lastrowid
        with conn.cursor() as cur:
            cur.execute(f"INSERT INTO {_QT.name} ({_QT.c('question_id')}, {_QT.c('tag_id')}) "
                        f"VALUES (%s, %s)", (question_id, tid))


# --- Settings (site config + a public lookup) -------------------------------
def site_setting(conn, key):
    """SAFE parameterized read of one setting (used for the site name in the header)."""
    with conn.cursor() as cur:
        cur.execute(f"SELECT {_ST.c('value')} AS value FROM {_ST.name} WHERE {_ST.c('name')} = %s",
                    (key,))
        row = cur.fetchone()
    return (row or {}).get("value")


def lookup_setting(conn, key_expr, rasp_mode="off"):
    """Public config lookup. VULNERABLE: the key is concatenated into the query,
    so `' UNION SELECT ...` (or a key naming the secret row) reaches every setting,
    including smtp_password and the maintenance flag."""
    sql = (f"SELECT {_ST.c('name')} AS name, {_ST.c('value')} AS value FROM {_ST.name} "
           f"WHERE {_ST.c('name')} = '" + key_expr + "'")
    rasp.guard(sql, f"SELECT {_ST.c('name')} AS name, {_ST.c('value')} AS value FROM {_ST.name} WHERE {_ST.c('name')} = %s",
               rasp_mode, route="config:lookup")
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


# --- API keys (developer settings) ------------------------------------------
def list_api_keys(conn, user_id, label_expr=None, rasp_mode="off"):
    """The signed-in user's API keys. VULNERABLE: an optional label filter is
    concatenated, so `' OR '1'='1` escapes the user_id scope and dumps everyone's
    keys (an access-control bypass through injection)."""
    proj = (f"{_AK.c('id')} AS id, {_AK.c('user_id')} AS user_id, "
            f"{_AK.c('api_key')} AS api_key, {_AK.c('label')} AS label")
    if label_expr is not None:
        sql = (f"SELECT {proj} FROM {_AK.name} WHERE {_AK.c('user_id')} = " + str(int(user_id))
               + f" AND {_AK.c('label')} LIKE '%" + label_expr + "%'")
        rasp.guard(sql, f"SELECT {proj} FROM {_AK.name} WHERE {_AK.c('user_id')} = %s AND {_AK.c('label')} LIKE %s",
                   rasp_mode, route="keys:filter")
        with conn.cursor() as cur:
            cur.execute(sql)
            return cur.fetchall(), sql
    sql = f"SELECT {proj} FROM {_AK.name} WHERE {_AK.c('user_id')} = %s"
    with conn.cursor() as cur:
        cur.execute(sql, (user_id,))
        return cur.fetchall(), sql


# --- Activity feed (audit log) ----------------------------------------------
def list_activity(conn, user_expr=None, limit=50, rasp_mode="off"):
    """Recent activity from `audit_log`. VULNERABLE: an optional user filter is
    concatenated into a sub-select, so it is a blind/second-order-style sink."""
    proj = (f"a.{_AL.c('action')} AS action, a.{_AL.c('detail')} AS detail, "
            f"a.{_AL.c('ip_address')} AS ip_address, a.{_AL.c('created_at')} AS created_at, "
            f"u.{_U.c('username')} AS username")
    frm = (f"FROM {_AL.name} a LEFT JOIN {_U.name} u ON u.{_U.c('id')} = a.{_AL.c('user_id')}")
    if user_expr:
        sql = (f"SELECT {proj} {frm} WHERE a.{_AL.c('user_id')} = "
               f"(SELECT {_U.c('id')} FROM {_U.name} WHERE {_U.c('username')} = '" + user_expr
               + f"') ORDER BY a.{_AL.c('created_at')} DESC LIMIT {int(limit)}")
        rasp.guard(sql, f"SELECT {proj} {frm} WHERE a.{_AL.c('user_id')} = (SELECT {_U.c('id')} FROM {_U.name} WHERE {_U.c('username')} = %s) ORDER BY ... LIMIT {int(limit)}",
                   rasp_mode, route="activity:filter")
    else:
        sql = f"SELECT {proj} {frm} ORDER BY a.{_AL.c('created_at')} DESC LIMIT {int(limit)}"
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall(), sql


def log_event(conn, user_id, action, detail, ip=None):
    """SAFE parameterized write of an activity row (called on login/post/vote)."""
    sql = (f"INSERT INTO {_AL.name} "
           f"({_AL.c('user_id')}, {_AL.c('action')}, {_AL.c('detail')}, {_AL.c('ip_address')}) "
           f"VALUES (%s, %s, %s, %s)")
    with conn.cursor() as cur:
        cur.execute(sql, (user_id, action, detail, ip))
    return sql


# --- Notifications -----------------------------------------------------------
def list_notifications(conn, user_id):
    """SAFE parameterized read of the signed-in user's notifications."""
    sql = (f"SELECT {_NT.c('id')} AS id, {_NT.c('message')} AS message, "
           f"{_NT.c('is_read')} AS is_read, {_NT.c('created_at')} AS created_at "
           f"FROM {_NT.name} WHERE {_NT.c('user_id')} = %s ORDER BY {_NT.c('created_at')} DESC LIMIT 50")
    with conn.cursor() as cur:
        cur.execute(sql, (user_id,))
        return cur.fetchall(), sql


def notify(conn, user_id, message):
    """Create a notification (stored via a parameterized insert; the message is a
    stored-XSS surface at render time, like answers and comments)."""
    sql = (f"INSERT INTO {_NT.name} ({_NT.c('user_id')}, {_NT.c('message')}, {_NT.c('is_read')}) "
           f"VALUES (%s, %s, 0)")
    with conn.cursor() as cur:
        cur.execute(sql, (user_id, message))
    return sql


def user_id_for(conn, username):
    """SAFE parameterized username -> id (used to route notifications)."""
    with conn.cursor() as cur:
        cur.execute(f"SELECT {_U.c('id')} AS id FROM {_U.name} WHERE {_U.c('username')} = %s",
                    (username,))
        row = cur.fetchone()
    return (row or {}).get("id")


# Dispatch helpers keyed by the resolved SQL_IMPL toggle.
SEARCH_IMPLS = {
    "concat": search_directory_concat,
    "param": search_directory_param,
    "proc": search_directory_proc,
}
LOGIN_IMPLS = {"concat": login_concat, "param": login_param}
