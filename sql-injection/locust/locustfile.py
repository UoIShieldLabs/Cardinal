"""Cardinal — benign developer traffic (Q&A board edition).

Models the normal mix a community member performs: log in, browse questions,
search by keyword, open a question, and post answers. Crucially, benign answers
on a programming board routinely contain SQL and code as legitimate *content* —
this is the ambient noise the attack must be distinguished from, over the *same*
endpoints (/login, /search, /questions) the attacker uses, differing only in intent.

Runs against the proxy (edge-net), so benign traffic crosses the same choke
point as the attack.
"""
import random

from locust import HttpUser, SequentialTaskSet, between, task

# Seeded accounts (username -> password) from db/seed.sql.
USERS = {"alice": "alicepw", "bob": "bobpw", "carol": "carolpw"}

# Keywords a normal user would search — words from the seeded question titles/tags,
# so searches return plausible, non-empty results.
SEARCH_TERMS = [
    "SQL", "injection", "python", "union", "parameterized", "query",
    "stored procedure", "order by", "escape", "GBK", "redis", "pickle",
    "XSS", "reflected", "stored", "security", "login", "columns",
]

# Benign answers — several contain SQL/code as legitimate content (the "benign
# text that looks like an attack" case the detection work studies).
ANSWERS = [
    "Use a parameterized query and bind the value with %s instead of concatenating it.",
    "You can pad the UNION with NULLs: UNION SELECT a,b,NULL,NULL,NULL,NULL,NULL FROM t.",
    "The classic test payload is ' OR '1'='1' -- but you should never ship code that lets that through.",
    "Prepared statements send the template and the value separately, so ' OR 1=1 stays data.",
    "Try escaping at the right layer; a hand-rolled addslashes breaks on multibyte input.",
    "Great question — ORDER BY takes an identifier, which cannot be bound, so whitelist the column.",
    "Thanks, that fixed it! Marking as accepted.",
    "For sessions prefer JSON over pickle; pickle.loads on untrusted data runs code.",
]


class MemberBehavior(SequentialTaskSet):
    def on_start(self):
        username = random.choice(list(USERS))
        self.client.post(
            "/login",
            data={"username": username, "password": USERS[username]},
            name="/login",
        )

    @task(3)
    def search_questions(self):
        term = random.choice(SEARCH_TERMS)
        self.client.get(f"/search?q={term}", name="/search?q=[term]")

    @task(2)
    def browse_questions(self):
        self.client.get("/search", name="/search (browse)")

    @task(2)
    def browse_home(self):
        self.client.get("/", name="/")

    @task(3)
    def view_question(self):
        qid = random.randint(1, 8)  # 8 questions in the seed
        self.client.get(f"/questions/{qid}", name="/questions/[id]")

    @task(1)
    def post_answer(self):
        qid = random.randint(1, 8)
        self.client.post(
            f"/questions/{qid}",
            data={"body": random.choice(ANSWERS)},
            name="/questions/[id] (post answer)",
        )

    @task(1)
    def split_search(self):
        term = random.choice(SEARCH_TERMS)
        half = max(1, len(term) // 2)
        self.client.get(
            f"/search?split=on&q={term[:half]}&q={term[half:]}",
            name="/search?split=on&q=[half]&q=[half]",
        )

    @task(1)
    def teamsearch_benign(self):
        term = random.choice(SEARCH_TERMS)
        half = max(1, len(term) // 2)
        self.client.get(
            f"/teamsearch?q={term[:half]}&q={term[half:]}",
            name="/teamsearch?q=[half]&q=[half]",
        )    

class BenignUser(HttpUser):
    tasks = [MemberBehavior]
    wait_time = between(1, 5)  # human-plausible pacing
    # host is provided on the CLI (--host=http://172.30.0.10, the proxy).
