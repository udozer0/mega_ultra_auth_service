#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="docker-compose.integration.yml"

cleanup() {
  docker compose -f "${COMPOSE_FILE}" down -v || true
}

cleanup_on_fail() {
  echo "\n--- auth container logs (tail=200) ---"
  docker compose -f "${COMPOSE_FILE}" logs auth --tail=200 || true
}

trap cleanup EXIT

docker compose -f "${COMPOSE_FILE}" up -d --build

python3 -m pip install -r tests/integration/requirements.txt

if ! pytest -q tests/integration -s; then
  cleanup_on_fail
  exit 1
fi
