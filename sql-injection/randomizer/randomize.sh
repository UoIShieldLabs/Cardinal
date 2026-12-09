#!/bin/bash
# Cardinal randomizer -- reshuffle the running lab's database (M2).
#
# One press/command: generate a new instance from a seed, rebuild the LIVE
# database in place (DROP/CREATE/INSERT -- no container is created or restarted),
# write the manifest, and reload the forum so it re-reads the names. The attack
# methodology is unchanged; only the names, data and secrets move.
#
#   ./randomize.sh                 # random seed (printed so you can reproduce it)
#   ./randomize.sh --seed 4172     # reproduce a specific instance
#
# Runs on the lab host (where Docker and the repo are). Everything happens inside
# the already-running db/webapp containers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SHARED_DIR="$REPO_DIR/shared"
GEN="$SCRIPT_DIR/generator.py"

# Kathara containers are Docker containers; talk to the same daemon the lab uses.
export DOCKER_HOST="${DOCKER_HOST:-unix://$HOME/.docker/run/docker.sock}"

SEED_OPT=""
if [ "${1:-}" = "--seed" ] && [ -n "${2:-}" ]; then
    SEED_OPT="$2"
fi

say() { printf '[randomize] %s\n' "$*" >&2; }

DB=$(docker ps --filter ancestor=cardinal/db --format '{{.Names}}' | head -1)
WEB=$(docker ps --filter ancestor=cardinal/webapp --format '{{.Names}}' | head -1)
if [ -z "$DB" ] || [ -z "$WEB" ]; then
    say "ERROR: could not find running db/webapp containers. Is the lab up (kathara lstart)?"
    exit 1
fi

# 1. Generate the instance: manifest + rebuild SQL into the host-backed shared
#    dir (mounted as /shared in every node). stdout of the generator is the seed.
say "generating instance (db=$DB)"
if [ -n "$SEED_OPT" ]; then
    SEED=$(python3 -I "$GEN" --seed "$SEED_OPT" \
        --manifest "$SHARED_DIR/schema.json" --sql "$SHARED_DIR/rebuild.sql")
else
    SEED=$(python3 -I "$GEN" \
        --manifest "$SHARED_DIR/schema.json" --sql "$SHARED_DIR/rebuild.sql")
fi

# 2. Rebuild the live database in place, as root (socket auth) inside the db node.
say "rebuilding live database from /shared/rebuild.sql"
docker exec "$DB" sh -c 'mariadb < /shared/rebuild.sql'

# 3. Reload the forum so it re-reads /shared/schema.json. gunicorn re-imports the
#    app on SIGHUP (no --preload), picking up the new names; no restart needed.
say "reloading forum (SIGHUP gunicorn)"
docker exec "$WEB" sh -c '
  master=$(for p in /proc/[0-9]*; do
    case "$(tr "\0" " " < "$p/cmdline" 2>/dev/null)" in *gunicorn*) echo "${p#/proc/}";; esac
  done | sort -n | head -1)
  [ -n "$master" ] && kill -HUP "$master"'

# M5 safety net: confirm every documented attack still lands on the new instance.
# Non-fatal (the instance stays up), but a failure is flagged loudly. Its report
# goes to stderr so stdout stays just the seed for callers (e.g. the control UI).
# Skip with CARDINAL_SKIP_VERIFY=1.
if [ "${CARDINAL_SKIP_VERIFY:-}" != "1" ]; then
    say "verifying attacks still land (safety net)"
    sleep 2
    if python3 "$SCRIPT_DIR/safety_net.py" 1>&2; then
        say "safety net: all attacks confirmed on the new instance"
    else
        say "WARNING: safety net reported broken attacks on this instance (see above)"
    fi
fi

say "done. seed=$SEED  (reproduce with: ./randomize.sh --seed $SEED)"
echo "$SEED"
