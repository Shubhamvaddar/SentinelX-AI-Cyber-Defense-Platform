#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

CMD="${1:-start}"

case "$CMD" in
  start)
    echo "Starting SentinelX Backend + Built SOC Dashboard on http://127.0.0.1:8000"
    exec .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000
    ;;
  dev-backend)
    exec .venv/bin/uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
    ;;
  dev-frontend)
    cd frontend && exec npm run dev
    ;;
  test)
    exec .venv/bin/pytest
    ;;
  simulate)
    exec .venv/bin/python -m tests.simulations.run_scenarios --scenario all
    ;;
  benchmark)
    exec .venv/bin/python -m tests.validation.benchmark_eval
    ;;
  *)
    echo "Usage: $0 {start|dev-backend|dev-frontend|test|simulate|benchmark}"
    exit 1
    ;;
esac
