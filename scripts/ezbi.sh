#!/usr/bin/env bash
# Convenience wrapper: build images, start/stop the stack, print the API key.
#   scripts/ezbi.sh build | up | down | key | logs | status
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  build)
    docker build -t ezbi-sandbox:latest sandbox
    docker compose build
    ;;
  up)
    docker image inspect ezbi-sandbox:latest >/dev/null 2>&1 || docker build -t ezbi-sandbox:latest sandbox
    docker compose up -d --build
    for _ in $(seq 1 60); do
      curl -sf -H 'Host: localhost:8000' http://127.0.0.1:8000/api/health >/dev/null && break
      sleep 0.5
    done
    curl -s -H 'Host: localhost:8000' http://127.0.0.1:8000/api/health; echo
    echo "API key (paste into the extension's options page):"
    docker compose exec -T gateway ezbi key
    ;;
  down) docker compose down ;;
  key) docker compose exec -T gateway ezbi key ;;
  logs) docker compose logs -f --tail=100 ;;
  status) docker ps --filter label=ezbi --format 'table {{.Names}}\t{{.Status}}\t{{.Label "ezbi.profile"}}' ;;
  *) echo "usage: $0 build|up|down|key|logs|status" >&2; exit 2 ;;
esac
