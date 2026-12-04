#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

component="${1:-all}"
case "$component" in
  mock|mockllm) targets=(mockllm) ;;
  gateway|admin|auditverify) targets=("$component") ;;
  all) targets=(gateway admin auditverify mockllm) ;;
  *) echo "usage: $0 [mock|gateway|admin|auditverify|all]" >&2; exit 64 ;;
esac

mkdir -p bin
if [[ "$component" != mock && "$component" != mockllm ]]; then
  source deploy/linux-tongsuo-env.sh
fi
for target in "${targets[@]}"; do
  if [[ "$target" == mockllm ]]; then
    CGO_ENABLED=0 go build -trimpath -o bin/mockllm ./cmd/mockllm
  else
    go build -trimpath -ldflags '-r $ORIGIN/lib' -o "bin/$target" "./cmd/$target"
  fi
  echo "Built bin/$target"
done
