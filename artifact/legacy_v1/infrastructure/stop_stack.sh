#!/bin/bash
# Stop the Context Manager stack and drop its volumes.
#
# Uses "docker compose down" scoped to this project. It does NOT run a global
# "docker system prune": tearing down unrelated containers, volumes and images
# is not this script's business.
set -euo pipefail

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$COMPOSE_DIR"

docker compose down -v --remove-orphans
echo "Stack stopped."
