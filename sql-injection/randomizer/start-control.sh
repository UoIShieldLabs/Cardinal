#!/bin/bash
# Start the instructor randomizer control service (M3) on the lab host.
#
#   CARDINAL_CONTROL_TOKEN=your-long-secret ./start-control.sh
#
# If no token is set, one is generated and printed. Then, from any machine on
# the lab network, browse to  http://<lab-host>:9443/  and enter the token.
# Override the port/bind with CARDINAL_CONTROL_PORT / CARDINAL_CONTROL_BIND.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# randomize.sh (invoked by the control) talks to the lab's Docker daemon.
export DOCKER_HOST="${DOCKER_HOST:-unix://$HOME/.docker/run/docker.sock}"
exec python3 "$SCRIPT_DIR/control.py"
