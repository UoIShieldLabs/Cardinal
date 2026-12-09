"""Schema manifest -- the single source of truth for the current table and column
names.

The app reads this ONCE at start-up to learn the schema, then runs static: it never
reads the manifest again while serving a request. Between runs the randomizer writes
a new manifest (and reseeds the database) to match; at the next boot the app simply
picks up whatever names are current.

Every query is composed from a *logical* name (e.g. the "questions" table, its
"title" column), which the manifest maps to the current *physical* name. SELECT
projections alias the physical name back to the logical one (`physical AS logical`),
so templates and route code keep using stable logical keys regardless of how the
instance was randomized.

If no manifest file is present the baseline below is used (physical == logical), so
behaviour is identical to a non-randomized lab.
"""
import json
import os

MANIFEST_FILE = os.environ.get("SCHEMA_MANIFEST", "/shared/schema.json")

# Baseline: the schema as it is built today. A randomized manifest overrides these
# physical names with believable alternatives chosen by the generator.
_BASELINE = {
    "seed": 0,
    "tables": {
        "questions": {"name": "questions", "cols": {
            "id": "id", "user_id": "user_id", "title": "title", "body": "body",
            "author": "author", "tags": "tags", "view_count": "view_count",
            "score": "score", "created_at": "created_at"}},
        "users": {"name": "users", "cols": {
            "id": "id", "username": "username", "email": "email",
            "display_name": "display_name", "title": "title", "department": "department",
            "bio": "bio", "status": "status", "homepage": "homepage",
            "reputation": "reputation", "created_at": "created_at"}},
        "credentials": {"name": "credentials", "cols": {
            "id": "id", "user_id": "user_id", "password": "password"}},
        "answers": {"name": "answers", "cols": {
            "id": "id", "question_id": "question_id", "author": "author", "body": "body",
            "score": "score", "accepted": "accepted", "created_at": "created_at"}},
        "comments": {"name": "comments", "cols": {
            "id": "id", "user_id": "user_id", "author": "author", "parent_type": "parent_type",
            "parent_id": "parent_id", "body": "body", "created_at": "created_at"}},
        "votes": {"name": "votes", "cols": {
            "id": "id", "user_id": "user_id", "target_type": "target_type",
            "target_id": "target_id", "value": "value", "created_at": "created_at"}},
        "api_keys": {"name": "api_keys", "cols": {
            "id": "id", "user_id": "user_id", "api_key": "api_key", "label": "label"}},
        "settings": {"name": "settings", "cols": {
            "id": "id", "name": "name", "value": "value"}},
        "tags": {"name": "tags", "cols": {
            "id": "id", "name": "name", "description": "description"}},
        "question_tags": {"name": "question_tags", "cols": {
            "id": "id", "question_id": "question_id", "tag_id": "tag_id"}},
        "audit_log": {"name": "audit_log", "cols": {
            "id": "id", "user_id": "user_id", "action": "action", "detail": "detail",
            "ip_address": "ip_address", "created_at": "created_at"}},
        "notifications": {"name": "notifications", "cols": {
            "id": "id", "user_id": "user_id", "message": "message",
            "is_read": "is_read", "created_at": "created_at"}},
    },
    # The question-search projection, in display order (logical column keys).
    "search_select": ["id", "title", "body", "author", "tags", "score", "created_at"],
    "admin_user": "dmccoy",
}


class _Table:
    __slots__ = ("name", "_cols")

    def __init__(self, d):
        self.name = d["name"]
        self._cols = dict(d.get("cols", {}))

    def c(self, logical):
        """Physical name of a logical column (identity if the manifest omits it)."""
        return self._cols.get(logical, logical)

    def proj(self, *logical):
        """`physical AS logical, ...` for the given columns, keeping row keys stable
        (logical) under randomization. ``prefix`` qualifies for a joined query."""
        return ", ".join("%s AS %s" % (self.c(k), k) for k in logical)


class Schema:
    def __init__(self, data):
        self.seed = data.get("seed", 0)
        self._t = {k: _Table(v) for k, v in data.get("tables", {}).items()}
        self._search_select = data.get("search_select", _BASELINE["search_select"])
        self.admin_user = data.get("admin_user", "")

    def t(self, logical):
        """The table playing a logical role (falls back to a same-named table)."""
        tbl = self._t.get(logical)
        return tbl if tbl is not None else _Table({"name": logical})

    def questions_projection(self):
        """`physical AS logical, ...` for the 7 question-search columns, in order.
        The AS keeps the returned row keys stable (logical) under randomization."""
        q = self.t("questions")
        return ", ".join("%s AS %s" % (q.c(k), k) for k in self._search_select)


def _load():
    try:
        with open(MANIFEST_FILE) as fh:
            return Schema(json.load(fh))
    except Exception:
        return Schema(_BASELINE)


# Read ONCE, at import (application start-up). Never re-read while serving.
SCHEMA = _load()
