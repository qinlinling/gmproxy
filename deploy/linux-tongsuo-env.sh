#!/usr/bin/env bash
# Sourced from the repository root by Linux build, test and deployment commands.
if [[ -z "${TONGSUO_ROOT:-}" ]]; then
  bash deploy/build-linux-tongsuo.sh
  TONGSUO_ROOT="$PWD/bin/tongsuo-linux-amd64"
fi
TONGSUO_ROOT="$(cd "$TONGSUO_ROOT" && pwd -P)"
if [[ ! -f "$TONGSUO_ROOT/include/openssl/ssl.h" ]]; then
  echo "Tongsuo headers are missing under $TONGSUO_ROOT" >&2
  return 2
fi

if [[ -f "$TONGSUO_ROOT/lib/libcrypto.so.1.1" && -f "$TONGSUO_ROOT/lib/libssl.so.1.1" ]]; then
  # The Go SDK uses -lcrypto/-lssl. Keep these aliases in build output rather
  # than modifying a verified checkout or linking the host's OpenSSL.
  mkdir -p bin/.tongsuo-link
  ln -sfn "$TONGSUO_ROOT/lib/libcrypto.so.1.1" bin/.tongsuo-link/libcrypto.so
  ln -sfn "$TONGSUO_ROOT/lib/libssl.so.1.1" bin/.tongsuo-link/libssl.so
  tongsuo_link_path="$PWD/bin/.tongsuo-link"
elif [[ -f "$TONGSUO_ROOT/lib/libcrypto.so" && -f "$TONGSUO_ROOT/lib/libssl.so" ]]; then
  tongsuo_link_path="$TONGSUO_ROOT/lib"
else
  echo "Tongsuo shared libraries are missing under $TONGSUO_ROOT" >&2
  return 2
fi

export TONGSUO_ROOT
export CGO_ENABLED=1
export CC="${CC:-gcc}"
export CGO_CFLAGS="\"-I$TONGSUO_ROOT/include\""
export CGO_LDFLAGS="\"-L$tongsuo_link_path\""
export LD_LIBRARY_PATH="$TONGSUO_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
