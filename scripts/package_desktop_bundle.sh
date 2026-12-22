#!/usr/bin/env bash
# Package one desktop fastnet-plugin-clash binary into a signed .fnplugin bundle.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: package_desktop_bundle.sh <binary> <bundle.fnplugin> <platform-key> <archive-name>" >&2
  exit 2
fi

binary=$1
bundle_path=$2
platform_key=$3
archive_name=$4

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

runner_temp="${RUNNER_TEMP:-/tmp}"
if command -v cygpath >/dev/null 2>&1; then
  runner_temp="$(cygpath -u "$runner_temp")"
fi
key_dir="${runner_temp}/fastnet-plugin-signing"
mkdir -p "$key_dir"
chmod 700 "$key_dir" || true

cleanup() {
  rm -rf "$key_dir"
}
trap cleanup EXIT

signed=0
if [ -n "$(printf '%s' "${FASTNET_PLUGIN_SIGNING_KEY:-}" | tr -d '[:space:]')" ]; then
  signed=1
  umask 077
  key_file="${key_dir}/signing.key"
  printf '%s\n' "$FASTNET_PLUGIN_SIGNING_KEY" > "$key_file"
  chmod 600 "$key_file"
  key_arg="$key_file"
  if command -v cygpath >/dev/null 2>&1; then
    key_arg="$(cygpath -w "$key_file")"
  fi
  "$binary" \
    --pack-bundle "$bundle_path" \
    --publisher github.com:0x8000/fastnet-plugins \
    --signing-key "$key_arg"
else
  ephemeral="${key_dir}/ephemeral.key"
  rm -f "$ephemeral"
  key_arg="$ephemeral"
  if command -v cygpath >/dev/null 2>&1; then
    key_arg="$(cygpath -w "$ephemeral")"
  fi
  "$binary" --pack-bundle "$bundle_path" --signing-key "$key_arg"
fi

if command -v python3 >/dev/null 2>&1; then
  py=python3
else
  py=python
fi

BUNDLE_PATH="$bundle_path" \
PLATFORM_KEY="$platform_key" \
ARCHIVE_NAME="$archive_name" \
BUNDLE_SIGNED="$signed" \
  "$py" - <<'PY'
import json
import os
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path("scripts").resolve()))
from sync_cargo_lock_versions import decode_publisher_key, load_publisher_keys

bundle_path = Path(os.environ["BUNDLE_PATH"])
if bundle_path.suffix.lower() != ".fnplugin":
    raise SystemExit(f"{bundle_path} must use the .fnplugin extension")
platform = os.environ["PLATFORM_KEY"]
archive_name = os.environ["ARCHIVE_NAME"]
signed = os.environ["BUNDLE_SIGNED"] == "1"
required = {
    "manifest.json",
    "manifest.sig",
    "help.md",
    f"bin/{platform}/{archive_name}",
}
with zipfile.ZipFile(bundle_path) as bundle:
    names = set(bundle.namelist())
    missing = sorted(required - names)
    if missing:
        raise SystemExit(f"{bundle_path} is missing {missing}")
    manifest = json.loads(bundle.read("manifest.json"))
if signed:
    signer = manifest.get("signer") or {}
    publisher = signer.get("publisher")
    if publisher != "github.com:0x8000/fastnet-plugins":
        raise SystemExit(
            "manifest signer.publisher must be github.com:0x8000/fastnet-plugins, "
            f"got {publisher!r}"
        )
    raw = decode_publisher_key(signer.get("public_key", ""))
    known = load_publisher_keys(Path(".well-known/fastnet-plugins.json"))
    if raw not in known:
        raise SystemExit(
            "manifest signer.public_key is not listed in .well-known/fastnet-plugins.json"
        )
print(f"verified {bundle_path}")
PY
