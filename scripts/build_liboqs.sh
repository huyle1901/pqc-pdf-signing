#!/usr/bin/env bash
# Build liboqs 0.16.0 from source with pinned, documented CMake flags.
# Output: third_party/liboqs-install (lib + headers + BUILD_INFO.json)
# Usage: bash scripts/build_liboqs.sh [--clean]
set -euo pipefail

LIBOQS_VERSION="0.16.0"
LIBOQS_COMMIT="5a1a854b0dc9f2141bdc771c555ee60c37950183"  # tag 0.16.0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${ROOT}/third_party/liboqs-src"
BUILD="${SRC}/build"
PREFIX="${OQS_INSTALL_PATH:-${ROOT}/third_party/liboqs-install}"

if [[ "${1:-}" == "--clean" ]]; then
  rm -rf "${SRC}" "${PREFIX}"
fi

# Pinned flags — keep identical on macOS and in Docker (see design spec S0).
FLAGS=(
  -DBUILD_SHARED_LIBS=ON
  -DOQS_USE_OPENSSL=ON
  -DOQS_USE_SHA2_OPENSSL=ON
  -DOQS_USE_SHA3_OPENSSL=OFF
  -DOQS_DIST_BUILD=ON
  -DOQS_BUILD_ONLY_LIB=ON
  -DCMAKE_BUILD_TYPE=Release
)

EXTRA=()
OPENSSL_BIN="openssl"
if [[ "$(uname -s)" == "Darwin" ]]; then
  OPENSSL_PREFIX="$(brew --prefix openssl@3)"
  EXTRA+=("-DOPENSSL_ROOT_DIR=${OPENSSL_PREFIX}")
  OPENSSL_BIN="${OPENSSL_PREFIX}/bin/openssl"
fi

if [[ ! -d "${SRC}" ]]; then
  mkdir -p "$(dirname "${SRC}")"
  git clone --quiet --depth 1 --branch "${LIBOQS_VERSION}" \
    https://github.com/open-quantum-safe/liboqs.git "${SRC}"
fi

cmake -S "${SRC}" -B "${BUILD}" "${FLAGS[@]}" "${EXTRA[@]}" \
  -DCMAKE_INSTALL_PREFIX="${PREFIX}" >/dev/null
cmake --build "${BUILD}" -j "$(getconf _NPROCESSORS_ONLN)" >/dev/null
cmake --install "${BUILD}" >/dev/null

COMMIT="$(git -C "${SRC}" rev-parse HEAD)"
if [[ "${COMMIT}" != "${LIBOQS_COMMIT}" ]]; then
  echo "error: liboqs source is at ${COMMIT}, expected ${LIBOQS_COMMIT} (tag ${LIBOQS_VERSION})" >&2
  exit 1
fi
COMPILER="$(cc --version 2>/dev/null | head -1)"
OPENSSL_VERSION="$("${OPENSSL_BIN}" version)"
PLATFORM="$(uname -sm)"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 - "${PREFIX}/BUILD_INFO.json" "${LIBOQS_VERSION}" "${COMMIT}" "${OPENSSL_VERSION}" \
  "${PLATFORM}" "${BUILT_AT}" "${COMPILER}" "${FLAGS[@]}" <<'PY'
import json, sys
out, version, commit, openssl, platform, built_at, compiler, *flags = sys.argv[1:]
json.dump({
    "liboqs_version": version,
    "git_commit": commit,
    "cmake_flags": flags,
    "openssl_version": openssl,
    "platform": platform,
    "built_at": built_at,
    "compiler": compiler,
}, open(out, "w"), indent=2)
PY

echo "liboqs ${LIBOQS_VERSION} installed to ${PREFIX}"
