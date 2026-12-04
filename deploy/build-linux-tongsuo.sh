#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

commit=5013daac8c892539312a8e40e3d874c170ac63f0
checksum=2c094773a2aed91373679060a705616d31ddf170628cf528fb48e702f095b1ca
install_root="$ROOT/bin/tongsuo-linux-amd64"
mkdir -p bin
exec 9>"$ROOT/bin/.tongsuo-build.lock"
flock 9
if [[ -f "$install_root/SOURCE" && -f "$install_root/SHA256SUMS" ]] &&
   cmp -s "$install_root/SOURCE" <(printf 'source_commit=%s\nsource_sha256=%s\n' "$commit" "$checksum") &&
   (cd "$install_root" && sha256sum --quiet -c SHA256SUMS); then
  exit 0
fi

if [[ "$(uname -m)" != x86_64 ]]; then
  echo 'The pinned Tongsuo build supports Linux amd64.' >&2
  exit 2
fi

staging="$(mktemp -d "$ROOT/bin/.tongsuo-source.XXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
archive="$staging/source.tar.gz"
if [[ -n "${GMPROXY_TONGSUO_SOURCE_ARCHIVE:-}" ]]; then
  cp -- "$GMPROXY_TONGSUO_SOURCE_ARCHIVE" "$archive"
else
  curl --fail --location --silent --show-error --retry 2 \
    --output "$archive" "https://codeload.github.com/Tongsuo-Project/Tongsuo/tar.gz/$commit"
fi
printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -

mkdir -p "$staging/source" "$staging/install"
tar -xzf "$archive" --strip-components=1 -C "$staging/source"
(
  cd "$staging/source"
  ./config shared enable-ntls enable-export-sm4 no-tests no-makedepend \
    --prefix="$install_root" --libdir=lib
  make -j "${GMPROXY_NATIVE_JOBS:-4}"
  make install_sw DESTDIR="$staging/install"
) >"$staging/build.log" 2>&1 || {
  tail -n 60 "$staging/build.log" >&2
  exit 1
}

prepared="$staging/install$install_root"
cp "$staging/source"/LICENSE{,.original} "$prepared/"
printf 'source_commit=%s\nsource_sha256=%s\n' "$commit" "$checksum" >"$prepared/SOURCE"
(
  cd "$prepared"
  sha256sum LICENSE LICENSE.original SOURCE lib/libcrypto.so.1.1 lib/libssl.so.1.1 >SHA256SUMS
  find ./include -type f -print0 | sort -z | xargs -0 sha256sum >>SHA256SUMS
)
if [[ -d "$install_root" ]]; then
  rm -rf -- "$install_root"
fi
mv -T -- "$prepared" "$install_root"
echo "Built Tongsuo source commit $commit"
