#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

unset TONGSUO_ROOT
source deploy/linux-tongsuo-env.sh
native="$TONGSUO_ROOT"
bash deploy/wsl2-build.sh all

mkdir -p dist
staging="$(mktemp -d "$ROOT/dist/.gmproxy-package.XXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
bundle="$staging/gmproxy-linux-amd64"
mkdir -p "$bundle/lib" "$bundle/deploy/config"
cp bin/{gateway,admin,mockllm,auditverify} "$bundle/"
cp "$native"/lib/{libcrypto.so.1.1,libssl.so.1.1} "$bundle/lib/"
cp "$native"/LICENSE{,.original} "$native/SOURCE" "$bundle/lib/"
cp LICENSE "$bundle/"
cp release/REPRODUCIBILITY.md "$bundle/README.md"
cp deploy/config/policy.yaml "$bundle/deploy/config/"

commit="$(git rev-parse HEAD)"
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  tree_state=modified
else
  tree_state=clean
fi
python3 - "$bundle" "$commit" "$tree_state" <<'PY'
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

bundle, commit, tree_state = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
files = sorted(path for path in bundle.rglob("*") if path.is_file())
metadata = {
    "version": os.environ.get("VERSION", "local"),
    "commit": commit,
    "tree_state": tree_state,
    "run_id": os.environ.get("RUN_ID", "local"),
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "platform": "linux/amd64",
    "artifacts": [
        {"path": path.relative_to(bundle).as_posix(), "sha256": sha256(path.read_bytes()).hexdigest()}
        for path in files
    ],
}
(bundle / "manifest.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
PY
archive=gmproxy-linux-amd64.tar.gz
tar -czf "$staging/$archive" -C "$staging" gmproxy-linux-amd64
(cd "$staging" && sha256sum "$archive" > SHA256SUMS)
mv "$staging/$archive" "$staging/SHA256SUMS" dist/
echo "Packaged dist/$archive and dist/SHA256SUMS"
