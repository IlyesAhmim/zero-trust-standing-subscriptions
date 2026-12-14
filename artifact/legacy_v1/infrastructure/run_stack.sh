#!/bin/bash
# Start the Context Manager stack and wait until Orion-LD answers.
#
# Scoped to this project's compose project name ("zerotrustdt"): it never
# touches containers, volumes or images belonging to anything else.
set -euo pipefail

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$COMPOSE_DIR"

docker compose up -d

echo "Waiting for Orion-LD to answer on :1026 ..."
for _ in $(seq 1 60); do
    if curl -sf http://localhost:1026/version > /dev/null 2>&1; then
        echo "All containers are running."
        exit 0
    fi
    sleep 2
done

echo "Orion-LD did not become ready in time." >&2
docker compose logs --tail=40 orion-ld >&2
exit 1
