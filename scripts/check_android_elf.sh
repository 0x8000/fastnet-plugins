#!/usr/bin/env bash
# Verify that an Android native plugin ELF depends only on Android NDK system libraries.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: check_android_elf.sh <elf-binary>" >&2
  exit 2
fi

binary=$1
if [ ! -f "$binary" ]; then
  echo "error: Android binary not found: $binary" >&2
  exit 1
fi

readobj=""
if [ -n "${ANDROID_NDK_HOME:-}" ]; then
  readobj="$(find "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt" -maxdepth 3 -name llvm-readobj -type f 2>/dev/null | head -n 1 || true)"
fi
if [ -z "$readobj" ] && command -v llvm-readobj >/dev/null 2>&1; then
  readobj="$(command -v llvm-readobj)"
fi

needed=""
if [ -n "$readobj" ]; then
  needed="$("$readobj" --needed-libs "$binary" | awk '/NeededLibraries \[/{flag=1;next}/\]/{flag=0}flag{gsub(/^[ \t]+|[ \t]+$/,""); if ($0 != "") print}')"
elif command -v readelf >/dev/null 2>&1; then
  needed="$(readelf -d "$binary" | sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\].*/\1/p')"
else
  echo "error: neither llvm-readobj nor readelf is available to inspect $binary" >&2
  exit 1
fi

if [ -z "$needed" ]; then
  echo "error: failed to read DT_NEEDED entries from $binary" >&2
  exit 1
fi

libs=()
disallowed=()
while IFS= read -r lib; do
  [ -n "$lib" ] || continue
  libs+=("$lib")
  case "$lib" in
    libc.so|libdl.so|libm.so|liblog.so) ;;
    *) disallowed+=("$lib") ;;
  esac
done <<<"$needed"

if [ "${#disallowed[@]}" -gt 0 ]; then
  echo "error: $binary has disallowed DT_NEEDED shared libraries: ${disallowed[*]}" >&2
  echo "all DT_NEEDED entries:" >&2
  printf '  %s\n' "${libs[@]}" >&2
  exit 1
fi

echo "verified Android ELF dependencies for $binary: ${libs[*]}"
