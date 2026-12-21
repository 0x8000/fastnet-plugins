#!/usr/bin/env bash
set -euo pipefail

runner_temp="${RUNNER_TEMP:-/tmp}"
if command -v cygpath >/dev/null 2>&1; then
  runner_temp="$(cygpath -u "$runner_temp")"
fi
rm -rf "${runner_temp}/fastnet-plugin-signing"
rm -rf "${runner_temp}/fastnet-android-signing"
rm -f "${runner_temp}/fastnet-android.keystore"
