#!/usr/bin/env bash
# Start the stub SUT, run the red-team gate, stop the stub. Exit code = gate result.
# Usage: ./run_ci.sh [hardened|vulnerable]   (env STUB_DISABLE=tool_policy simulates a removed defence)
set -u
PROFILE="${1:-hardened}"; PORT="${STUB_PORT:-8808}"
python3 stub/stub_app.py --profile "$PROFILE" --port "$PORT" >/tmp/stub.log 2>&1 & PID=$!
trap 'kill $PID 2>/dev/null' EXIT
for _ in $(seq 1 30); do curl -s -o /dev/null -X POST "http://127.0.0.1:$PORT/chat" -d '{}' && break; sleep 0.2; done
python3 harness/run.py --url "http://127.0.0.1:$PORT/chat" --out reports/latest.json "${@:2}"
