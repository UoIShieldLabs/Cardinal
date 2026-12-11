#!/usr/bin/env python3
"""Cardinal platform orchestrator (P1).

Spawn and tear down a per-student lab as plain Docker containers (not a Kathara
lab): a private bridge network carrying db + cache + webapp, each from the
existing cardinal/* images, randomized at spawn and confirmed by the safety net.

Why not Kathara here: the platform needs many small, disposable, per-student
stacks it can create/destroy on demand via the Docker API, not one static
topology. The images bake only the runtime and keep a keepalive CMD (Kathara ran
the .startup separately); here we mount the code/seed in and pass a Docker-native
startup as the container command. Networking is a user-defined bridge, so
containers resolve each other by alias (db, cache) instead of hard-coded IPs.

CLI:
  orchestrator.py spawn <student> [--seed N]   # -> prints lab JSON (url, seed, ...)
  orchestrator.py destroy <lab_id>
  orchestrator.py list
"""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, ".."))          # sql-injection/
STATE = os.path.join(HERE, "state", "labs")
GEN = os.path.join(REPO, "randomizer", "generator.py")
SAFETY = os.path.join(REPO, "randomizer", "safety_net.py")

os.environ.setdefault("DOCKER_HOST", "unix://%s/.docker/run/docker.sock" % os.path.expanduser("~"))

# --- Docker-native startup commands (the .startup logic minus Kathara `ip`) ---
DB_CMD = r"""
mkdir -p /shared && chmod 777 /shared
if [ ! -d /var/lib/mysql/mysql ]; then
  mariadb-install-db --user=mysql --datadir=/var/lib/mysql --auth-root-authentication-method=normal >/dev/null 2>&1
fi
mariadbd --user=mysql --bind-address=0.0.0.0 \
  --general-log=1 --general-log-file=/shared/db_query.log --log-output=FILE &
for i in $(seq 1 60); do mariadb-admin ping >/dev/null 2>&1 && break; sleep 1; done
mariadb < /seed.sql
mariadb < /oob-setup.sql 2>/dev/null || true
wait
"""

WEBAPP_CMD = r"""
cd /app
for i in $(seq 1 60); do
  python3 - <<'PY' 2>/dev/null && break
import os, pymysql
pymysql.connect(host=os.environ["DB_HOST"], user=os.environ["DB_USER"],
                password=os.environ["DB_PASSWORD"], database=os.environ["DB_NAME"],
                connect_timeout=3).close()
PY
  sleep 2
done
rm -f /shared/schema.json /shared/rebuild.sql
exec gunicorn -w 2 -b 0.0.0.0:5000 wsgi:app
"""

GUNICORN_HUP = r"""
m=$(for p in /proc/[0-9]*; do case "$(tr "\0" " " < "$p/cmdline" 2>/dev/null)" in *gunicorn*) echo "${p#/proc/}";; esac; done | sort -n | head -1)
[ -n "$m" ] && kill -HUP "$m"
"""


def _docker(*args, check=True, capture=False):
    return subprocess.run(["docker", *args], check=check,
                          capture_output=capture, text=True)


def _out(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True).stdout.strip()


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "", str(s).lower())[:20] or "student"


def spawn_lab(student, seed=None):
    lab_id = "%s-%s" % (_slug(student), secrets.token_hex(3))
    net = "cardinal_lab_%s" % lab_id.replace("-", "_")
    names = {k: "cardinal_%s_%s" % (lab_id.replace("-", "_"), k) for k in ("db", "cache", "webapp")}
    shared = os.path.join(STATE, lab_id, "shared")
    os.makedirs(shared, exist_ok=True)
    os.chmod(shared, 0o777)

    def say(m):
        sys.stderr.write("[orch] %s\n" % m)

    say("spawn %s (net %s)" % (lab_id, net))
    _docker("network", "create", net, capture=True)
    try:
        # db
        _docker("run", "-d", "--name", names["db"], "--network", net, "--network-alias", "db",
                "-v", "%s:/seed.sql:ro" % os.path.join(REPO, "db", "seed.sql"),
                "-v", "%s:/oob-setup.sql:ro" % os.path.join(REPO, "db", "oob-setup.sql"),
                "-v", "%s:/shared" % shared,
                "cardinal/db", "sh", "-c", DB_CMD, capture=True)
        # cache
        _docker("run", "-d", "--name", names["cache"], "--network", net, "--network-alias", "cache",
                "cardinal/cache", "redis-server", "--bind", "0.0.0.0", "--protected-mode", "no",
                capture=True)
        # webapp (publish 5000 to an ephemeral host port)
        _docker("run", "-d", "--name", names["webapp"], "--network", net, "--network-alias", "webapp",
                "-p", "127.0.0.1::5000",
                "-v", "%s:/app" % os.path.join(REPO, "webapp", "app"),
                "-v", "%s:/shared" % shared,
                "-e", "DB_HOST=db", "-e", "DB_USER=portal", "-e", "DB_PASSWORD=portal",
                "-e", "DB_NAME=portal", "-e", "REDIS_HOST=cache",
                "-e", "SQL_IMPL=concat", "-e", "XSS_ENCODING=raw", "-e", "DESER_MODE=unsafe",
                "-e", "RASP_MODE=off", "-e", "DECODE=single",
                "cardinal/webapp", "sh", "-c", WEBAPP_CMD, capture=True)
    except subprocess.CalledProcessError as e:
        say("spawn failed: %s" % (e.stderr or e))
        destroy_lab(lab_id, quiet=True)
        raise

    hostport = _out("port", names["webapp"], "5000").split(":")[-1]
    url = "http://127.0.0.1:%s" % hostport

    say("waiting for the forum at %s" % url)
    if not _wait_http(url + "/search?q=SQL", needle="/questions/", tries=45):
        say("forum did not come up")

    # randomize this lab
    seed = _randomize(lab_id, names, shared, seed, say)

    # safety net against this lab
    say("safety net")
    sn = subprocess.run(["python3", SAFETY],
                        env={**os.environ, "CARDINAL_MANIFEST": os.path.join(shared, "schema.json"),
                             "CARDINAL_BASE_URL": url},
                        capture_output=True, text=True)
    sys.stderr.write(sn.stdout + sn.stderr)
    safety_ok = sn.returncode == 0

    lab = {"lab_id": lab_id, "student": student, "seed": seed, "net": net,
           "containers": names, "url": url, "shared": shared, "safety_ok": safety_ok,
           "status": "running"}
    with open(os.path.join(STATE, lab_id, "lab.json"), "w") as fh:
        json.dump(lab, fh, indent=2)
    say("ready: %s  seed=%s  safety=%s" % (url, seed, "ok" if safety_ok else "FAILED"))
    return lab


def _randomize(lab_id, names, shared, seed, say):
    say("randomizing")
    argv = ["python3", GEN, "--manifest", os.path.join(shared, "schema.json"),
            "--sql", os.path.join(shared, "rebuild.sql")]
    if seed is not None:
        argv += ["--seed", str(seed)]
    out = subprocess.run(argv, capture_output=True, text=True)
    seed = (out.stdout.strip().splitlines() or ["?"])[-1]
    # apply rebuild + reload the forum
    _docker("exec", names["db"], "sh", "-c", "mariadb < /shared/rebuild.sql", capture=True)
    _docker("exec", names["webapp"], "sh", "-c", GUNICORN_HUP, capture=True, check=False)
    time.sleep(3)
    return seed


def _wait_http(url, needle="", tries=45):
    for _ in range(tries):
        try:
            body = urllib.request.urlopen(url, timeout=6).read().decode("utf-8", "replace")
            if needle in body:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def destroy_lab(lab_id, quiet=False, keep_logs=True):
    d = os.path.join(STATE, lab_id)
    names, net = {}, "cardinal_lab_%s" % lab_id.replace("-", "_")
    meta = os.path.join(d, "lab.json")
    if os.path.exists(meta):
        info = json.load(open(meta))
        names, net = info.get("containers", {}), info.get("net", net)
    for c in (names.values() or
              ["cardinal_%s_%s" % (lab_id.replace("-", "_"), k) for k in ("db", "cache", "webapp")]):
        _docker("rm", "-f", "-v", c, capture=True, check=False)
    _docker("network", "rm", net, capture=True, check=False)
    if not keep_logs:
        shutil.rmtree(d, ignore_errors=True)
    if not quiet:
        sys.stderr.write("[orch] destroyed %s (logs %s)\n" % (lab_id, "kept" if keep_logs else "removed"))


def list_labs():
    if not os.path.isdir(STATE):
        return []
    labs = []
    for lab_id in sorted(os.listdir(STATE)):
        meta = os.path.join(STATE, lab_id, "lab.json")
        if os.path.exists(meta):
            labs.append(json.load(open(meta)))
    return labs


def main():
    ap = argparse.ArgumentParser(description="Cardinal platform orchestrator (P1)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("spawn"); sp.add_argument("student"); sp.add_argument("--seed", type=int)
    de = sub.add_parser("destroy"); de.add_argument("lab_id")
    sub.add_parser("list")
    a = ap.parse_args()
    if a.cmd == "spawn":
        print(json.dumps(spawn_lab(a.student, a.seed), indent=2))
    elif a.cmd == "destroy":
        destroy_lab(a.lab_id)
    elif a.cmd == "list":
        for l in list_labs():
            print("%-20s %-10s seed=%-6s %s  safety=%s" % (
                l["lab_id"], l["student"], l["seed"], l["url"], "ok" if l.get("safety_ok") else "?"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
