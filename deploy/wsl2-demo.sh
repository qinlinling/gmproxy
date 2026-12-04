#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

bash deploy/wsl2-build.sh mock
port="${MOCK_DEMO_PORT:-19001}"
log="$(mktemp)"
bin/mockllm -addr "127.0.0.1:$port" >"$log" 2>&1 &
pid=$!
cleanup() {
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  rm -f -- "$log"
}
trap cleanup EXIT

base_url="http://127.0.0.1:$port"
for _ in {1..50}; do
  kill -0 "$pid"
  if curl -fsS --max-time 1 "$base_url/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -fsS --max-time 5 -X POST "$base_url/v1/chat/completions" \
  -H 'Content-Type: application/json' \
  --data '{"model":"mock-1k","messages":[{"role":"user","content":"demo"}]}' \
  | python3 -c 'import json, sys; assert len(json.load(sys.stdin)["choices"][0]["message"]["content"].encode()) == 1024'
echo 'MOCK_PASS: mockllm 1KB smoke test'
