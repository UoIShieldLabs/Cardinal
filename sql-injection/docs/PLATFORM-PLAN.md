# Cardinal Platform — Build Plan

A plan to grow Cardinal from one shared, randomizable SQL-injection lab into a
**multi-tenant teaching platform**: each student attacks their own private,
ephemeral, randomized lab; every action is attributed to them by a *trusted*
session→student binding; and grading is **logs-first** — a recovered secret
counts only when the student's own recorded steps show them extracting it.

> Status: planning. The single-lab machinery (M1–M5: manifest indirection,
> seeded generator + `randomize.sh`, control button, checker + logs-first timing,
> safety net) is built and merged; the logs-first per-attacker trail/verdict is in
> review. This plan reuses all of it **per student**.

---

## 1. Principles
- **One private lab per student**, freshly randomized, disposable.
- **Trusted attribution**: identity is injected by the platform, never self-asserted.
- **Logs-first grading**: the step-by-step action log is the evidence; the submitted value is only a claim.
- **Ephemeral labs, durable logs**: the lab is thrown away; the attributed log snapshot is kept.
- Interim scope: ~5 predetermined students, select-identity (no real auth), SQLi scenario.

## 2. Architecture
Two planes and a store.

**Control plane — one central admin container** (the only user-facing surface):
- **Entry / select-identity** — the student picks who they are.
- **Router / proxy** — forwards a session into its lab, injecting trusted identity headers.
- **Orchestrator** — spawns/tears down per-student lab containers via the Docker API.
- **Store** — students, sessions, labs, submissions, and snapshotted logs.
- **Grader** — the logs-first checker.
- **Admin dashboard** — instructor overview and trail review.

**Data plane — per-student containers**: on spawn, bring up a minimal stack per
student — `webapp` + `db` (+ `cache` for sessions) — reusing the existing
`cardinal/webapp` and `cardinal/db` images, orchestrated directly with Docker on a
**per-student isolated network** (not a Kathará lab each). Each is randomized at spawn.

**Request path**: student → control-plane router (authenticates the session cookie,
looks up their lab, injects `X-Cardinal-Student` / `X-Cardinal-Session`) → their
`webapp`. The webapp records those trusted headers in its trace — this replaces the
spoofable `?who=` handle and is what makes attribution trustworthy.

## 3. Identity & sessions
- **Students**: a fixed roster (~5) seeded into the store (`student_id`, `display_name`).
- **Select identity**: the entry page lists them; picking one creates a session + cookie. No credentials yet (P7 adds real auth).
- **Visible session id**: shown in the lab UI (“you are *Alice*, session `s-7f3a…`”).
- **Multiple sessions per user**: all roll up to one `student_id`.
- **Enforcement**: only the router sets the identity headers; the per-student webapp is never directly reachable, so a student can’t tag actions as someone else.

## 4. Lab lifecycle (one per student, ephemeral)
1. **Spawn** — orchestrator creates a per-student network, runs `db` then `webapp` (+`cache`) labelled `student=<id>`, runs the randomizer against that db (seed recorded), writes the manifest to that lab’s volume, registers the lab + route, and runs the safety net before handing over.
2. **Work** — student attacks their forum through the router; actions logged and attributed.
3. **Submit** — the grader **pulls** the lab’s logs, **snapshots** them under the student, grades against that lab’s manifest answer key, writes `submissions`.
4. **Teardown** — containers + network destroyed; **only the snapshot persists** (also on TTL/idle).

## 5. Data model (control-plane store; e.g. SQLite + a logs dir)
- `students(id, display_name)` — the five.
- `sessions(session_id, student_id, created_at, last_seen, lab_id)`.
- `labs(lab_id, student_id, seed, status[spawning|running|torndown], net, webapp_cid, db_cid, created_at, manifest_json)` — `manifest_json` holds the lab’s names + answer key (`secrets`).
- `submissions(sub_id, student_id, session_id, lab_id, submitted_at, snapshot_path, verdicts_json)` — per-target `{correct, verdict, elapsed, steps}`.
- Logs snapshotted to `store/logs/<student>/<sub_id>/` (`trace.jsonl`, `submissions.jsonl`, `db_query.log`).

## 6. Interfaces
**Student (control plane)**
- `GET /` — pick identity (the 5).
- `POST /join` — create session + spawn (or reuse) the student’s lab → enter it. One lab per student.
- `/lab/*` — reverse-proxied to their `webapp`, identity headers injected.
- `GET /submit`, `POST /submit` — submission/checker UI → pull + snapshot + grade.
- Visible session id + lab status.

**Admin (control plane, admin-gated)**
- `GET /admin` — dashboard: students, who has a live lab, who submitted, verdicts, timing.
- `GET /admin/student/<id>` — their sessions, submissions, and the step-by-step trail (verified/blind/unverified per step).
- `POST /admin/teardown/<lab>`, `POST /admin/reset`.

## 7. Logging & grading (logs-first, per student)
Each lab captures `request → payload → SQL → output` in `trace.jsonl`, attributed by
the trusted identity headers. The grader (today’s `checker.py` logic) runs against the
**snapshot + that lab’s manifest answer key** and returns, per target:
- `verified-in-band` — the secret appears in that student’s own response (cite the step),
- `verified-blind` — their trail injects against the secret’s table (markers like `UNION`/`SUBSTRING`) with no in-band leak,
- `unverified` — correct value, but nothing in their log attacks the secret (likely a copy).

The ordered trail and per-student time-to-crack are shown to the instructor.

## 8. Reuse of the single-lab work (M1–M5)
- **Images** `cardinal/webapp`, `cardinal/db` reused unchanged.
- **M2 generator + M5 safety net** run *per student* at spawn.
- **M3 control button** generalizes into the orchestrator’s spawn/teardown.
- **M4 checker + the logs-first verdict/trail** become the central grader.
- **M1 indirection** unchanged; the forum reads its manifest once at boot.

## 9. Build order (each milestone independently testable)

| # | Milestone | Delivers | Done when |
|---|---|---|---|
| **P0** | Commit logs-first work | per-attacker trail + verdict, checker UI, path fix | merged; clean baseline |
| **P1** | Dockerized lab stack | spawn/teardown one randomized `webapp+db(+cache)` on an isolated net via the Docker API | `spawn`/`destroy` yield a working, safety-net-green lab |
| **P2** | Control container + identity | central container, store seeded with 5 students, select-identity, session id issued & shown | picking a student creates a session with a visible id |
| **P3** | Router + trusted attribution | reverse-proxy `/lab/*`, inject identity headers; forum records them; drop `?who=` | two students concurrently, isolated, correctly attributed |
| **P4** | Join = spawn | `POST /join` spawns (or reuses) the student’s lab and enters it; one per student | a student goes list → lab in one flow |
| **P5** | Submit = pull + snapshot + grade + teardown | frozen per-student log snapshot, logs-first verdict, lab destroyed | submission yields a graded snapshot and reaps the lab |
| **P6** | Admin dashboard | signups / labs / submissions / verdicts + trail viewer + teardown | instructor sees who joined & submitted and reviews any trail |
| **P7** | Hardening (later) | real auth, resource quotas, lab TTL / auto-reap, concurrency limits, signup | runs a full class safely |

## 10. Security & risks
- **The Docker API from inside the control container is the main trust surface** — admin-only, never reachable by students or proxied to a lab.
- **Isolation** — each lab on its own Docker network; labs cannot reach each other or the control store.
- **Resource use** — N × (webapp+db+cache); needs limits and reaping (P7); start with a small cap.
- **Scope shift** — we leave Kathará’s nine-node topology for a trimmed per-student stack; the WAF / proxy / OOB / deserialization nodes are out of per-student scope until a scenario needs them.
- **Interim auth** — select-identity is not authentication; P7 adds credentials before any real/shared use.

---

*Advisor-facing summary (with diagrams) is rendered separately as
`cardinal-platform-build-plan.pdf`.*
