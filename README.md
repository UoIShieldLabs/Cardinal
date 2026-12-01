# Cardinal

Each lab is self-contained in its own directory with its own README and setup.

## Labs

### [`sql-injection/`](sql-injection/) — web-app attacks (Kathara)

A minimal [Kathara](https://www.kathara.org/) lab: a vulnerable Stack Overflow–style
**Q&A board** webapp behind a Coraza WAF (OWASP CRS) choke point, a seeded MariaDB, a
Locust benign-traffic generator, and an attacker node with sqlmap — all watched by a
passive monitor. The one webapp exposes **SQL injection**, **XSS**, and
**insecure-deserialization** surfaces, each toggleable per request so an attack and
its byte-identical benign request share the same route. On a Q&A board users
legitimately post SQL and code as content, so the "benign input that looks like an
attack" false positive is the board's native behaviour.

→ See [`sql-injection/README.md`](sql-injection/README.md) and the
[`TUTORIAL.md`](sql-injection/TUTORIAL.md) walkthrough.

### [`volumetric-vs-flashcrowd/`](volumetric-vs-flashcrowd/) — DDoS vs. flash crowd (Docker Compose)

A three-network testbed (external / DMZ / protected) with a router, an IDS, and a
victim web stack. It drives two superficially similar load spikes against the same
target — a **volumetric SYN flood** and a **legitimate flash crowd** of real HTTP
traffic — so detectors can be evaluated against both attack and ground-truth benign
surge.

→ See the per-component READMEs under
[`volumetric-vs-flashcrowd/`](volumetric-vs-flashcrowd/).
