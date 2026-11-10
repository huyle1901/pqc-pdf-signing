#!/usr/bin/env bash
# Official benchmark run (design spec S3). Run on the measurement machine, plugged in, with
# heavy apps closed. Usage: bash scripts/run_all_experiments.sh [quick|full]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${1:-full}"
cd "${ROOT}"
if [[ "$(uname -s)" == "Darwin" ]] && pmset -g batt | head -1 | grep -q "Battery Power"; then
  echo "warning: running on battery power — plug in for official numbers" >&2
fi
OUTPUT="$(uv run pqc-pdf bench --profile "${PROFILE}" | tee /dev/stderr)"
RUN_DIR="$(printf '%s\n' "${OUTPUT}" | sed -n 's/^results written to //p' | tail -1)"
if [[ -z "${RUN_DIR}" || ! -d "${RUN_DIR}" ]]; then
  echo "error: could not determine the results directory" >&2
  exit 1
fi
uv run pqc-pdf plots "${RUN_DIR}" >/dev/null
echo "done: ${RUN_DIR} (figures in ${RUN_DIR}/figures)"
