#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Runtime inputs come from the invoking shell. Only generated test values are
# suitable for the demo. The same salt and state paths are shared by both planes.
: "${GM_MASTER_KEK:?Set GM_MASTER_KEK before starting the gateway}"
: "${GM_AUDIT_USER_SALT:?Set GM_AUDIT_USER_SALT before starting the stack}"
: "${GM_ADMIN_BASIC_USER:?Set GM_ADMIN_BASIC_USER for the demo Admin}"
if [[ -z "${GM_ADMIN_BASIC_PASSWORD:-}" && -z "${GM_ADMIN_BASIC_PASSWORD_FILE:-}" ]]; then
  echo 'Set GM_ADMIN_BASIC_PASSWORD or GM_ADMIN_BASIC_PASSWORD_FILE' >&2
  exit 2
fi

RUNTIME="$ROOT/runtime"
mkdir -p "$RUNTIME"
export GM_VKEY_STORE="${GM_VKEY_STORE:-$RUNTIME/vkeys.sqlite}"
export GM_VKEY_INVALIDATION_FILE="${GM_VKEY_INVALIDATION_FILE:-$RUNTIME/vkey-invalidation.jsonl}"
export GM_AUDIT_DIR="${GM_AUDIT_DIR:-$RUNTIME/audit}"
export GM_POLICY="${GM_POLICY:-$ROOT/deploy/config/policy.yaml}"
export GM_UPSTREAM_URL="${GM_UPSTREAM_URL:-http://127.0.0.1:9001}"
export GM_DATA_ADDR="${GM_DATA_ADDR:-127.0.0.1:8443}"
export GM_ADMIN_ADDR="${GM_ADMIN_ADDR:-127.0.0.1:9090}"
export GM_SERVER_PUBLIC_KEY_FILE="${GM_SERVER_PUBLIC_KEY_FILE:-$RUNTIME/server-public-key.b64}"

bash deploy/wsl2-build.sh all
source deploy/linux-tongsuo-env.sh

start_component() {
  local name="$1" health="$2" ready_status="$3"
  shift 3
  local pid_file="$RUNTIME/$name.pid" pid status
  if [[ -f "$pid_file" ]]; then
    pid="$(cat "$pid_file")"
    if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
      echo "$name already running with PID $pid"
      return 0
    fi
  fi
  nohup "bin/$name" "$@" >"$RUNTIME/$name.log" 2>&1 < /dev/null &
  pid=$!
  printf '%s\n' "$pid" >"$pid_file"
  for _ in {1..50}; do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    status="$(curl -sS --max-time 1 -o /dev/null -w '%{http_code}' "$health" 2>/dev/null || true)"
    if [[ "$status" == "$ready_status" ]]; then
      echo "Started $name"
      return 0
    fi
    sleep 0.1
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  rm -f -- "$pid_file"
  echo "$name did not become ready. See $RUNTIME/$name.log" >&2
  return 1
}

start_component mockllm http://127.0.0.1:9001/healthz 200 -addr 127.0.0.1:9001
start_component admin "${GM_ADMIN_HEALTH_URL:-http://127.0.0.1:${GM_ADMIN_ADDR##*:}/admin/v1/vkeys}" 401
start_component gateway "${GM_DATA_HEALTH_URL:-http://127.0.0.1:${GM_DATA_ADDR##*:}/healthz}" 200
