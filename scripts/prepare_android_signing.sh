#!/usr/bin/env bash
# Prepare a PKCS#12 Android release signing keystore from PEM secrets, base64 keystore secrets,
# or an ephemeral self-signed certificate so Android always builds a release APK.
set -euo pipefail

runner_temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
if command -v cygpath >/dev/null 2>&1; then
  runner_temp="$(cygpath -u "$runner_temp")"
fi

umask 077
signing_dir="${runner_temp}/fastnet-android-signing"
rm -rf "$signing_dir"
mkdir -p "$signing_dir"
chmod 700 "$signing_dir"

keystore_path=""
keystore_password=""
key_alias=""
key_password=""
expected_cert_sha256=""
signing_mode=""

if [ -n "${ANDROID_SIGNING_PRIVATE_KEY:-}" ] && [ -n "${ANDROID_SIGNING_CERTIFICATE:-}" ]; then
  signing_mode="pem"
  python3 - "$signing_dir/android-key.pem" "$signing_dir/android-cert.pem" <<'PY'
import base64
import os
import pathlib
import re
import sys

def normalize_pem(raw: str) -> str:
    text = raw.strip().replace("\r\n", "\n")
    if "\\n" in text and "\n" not in text:
        text = text.replace("\\n", "\n")
    if "-----BEGIN " not in text:
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8").strip()
            if "-----BEGIN " in decoded:
                text = decoded.replace("\r\n", "\n")
        except Exception:
            pass
    if "-----BEGIN " in text and "\n" not in text:
        m = re.match(r"^(-----BEGIN [^-]+-----)\s*(.*?)\s*(-----END [^-]+-----)$", text)
        if m:
            body = re.sub(r"\s+", "", m.group(2))
            wrapped = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
            text = f"{m.group(1)}\n{wrapped}\n{m.group(3)}"
    return text + "\n"

pathlib.Path(sys.argv[1]).write_text(normalize_pem(os.environ["ANDROID_SIGNING_PRIVATE_KEY"]), encoding="utf-8")
pathlib.Path(sys.argv[2]).write_text(normalize_pem(os.environ["ANDROID_SIGNING_CERTIFICATE"]), encoding="utf-8")
PY
  keystore_password="$(openssl rand -hex 32)"
  key_password="$keystore_password"
  key_alias="fastnet"
  keystore_path="${signing_dir}/android-release.p12"
  export ANDROID_SIGNING_PRIVATE_KEY_PASSWORD="${ANDROID_SIGNING_PRIVATE_KEY_PASSWORD:-}"
  export FASTNET_TMP_P12_PASS="$keystore_password"
  openssl pkcs12 -export -name "$key_alias" \
    -inkey "$signing_dir/android-key.pem" \
    -in "$signing_dir/android-cert.pem" \
    -passin env:ANDROID_SIGNING_PRIVATE_KEY_PASSWORD \
    -passout env:FASTNET_TMP_P12_PASS \
    -out "$keystore_path"
  expected_cert_sha256="$(openssl x509 -in "$signing_dir/android-cert.pem" -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f 1)"
elif [ -n "${FASTNET_ANDROID_KEYSTORE_BASE64:-}" ] \
  && [ -n "${FASTNET_ANDROID_KEYSTORE_PASSWORD:-}" ] \
  && [ -n "${FASTNET_ANDROID_KEY_ALIAS:-}" ] \
  && [ -n "${FASTNET_ANDROID_KEY_PASSWORD:-}" ]; then
  signing_mode="keystore"
  keystore_path="${signing_dir}/fastnet-android.keystore"
  printf '%s' "$FASTNET_ANDROID_KEYSTORE_BASE64" | base64 -d > "$keystore_path"
  keystore_password="$FASTNET_ANDROID_KEYSTORE_PASSWORD"
  key_alias="$FASTNET_ANDROID_KEY_ALIAS"
  key_password="$FASTNET_ANDROID_KEY_PASSWORD"
else
  signing_mode="ephemeral"
  keystore_password="$(openssl rand -hex 32)"
  key_password="$keystore_password"
  key_alias="fastnet-ephemeral"
  keystore_path="${signing_dir}/android-ephemeral.p12"
  openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
    -subj "/CN=FastNet Plugins Ephemeral Builder/O=FastNet" \
    -keyout "$signing_dir/ephemeral-key.pem" \
    -out "$signing_dir/ephemeral-cert.pem" >/dev/null 2>&1
  export FASTNET_TMP_P12_PASS="$keystore_password"
  openssl pkcs12 -export -name "$key_alias" \
    -inkey "$signing_dir/ephemeral-key.pem" \
    -in "$signing_dir/ephemeral-cert.pem" \
    -passout env:FASTNET_TMP_P12_PASS \
    -out "$keystore_path"
  expected_cert_sha256="$(openssl x509 -in "$signing_dir/ephemeral-cert.pem" -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f 1)"
  echo "note: Android release signing secrets are not configured; using an ephemeral self-signed release certificate" >&2
fi

if [ -n "${GITHUB_ENV:-}" ]; then
  printf '::add-mask::%s\n' "$keystore_password"
  printf '::add-mask::%s\n' "$key_password"
  {
    echo "FASTNET_ANDROID_SIGNING_MODE=${signing_mode}"
    echo "FASTNET_ANDROID_KEYSTORE_PATH=${keystore_path}"
    echo "FASTNET_ANDROID_KEYSTORE_PASSWORD=${keystore_password}"
    echo "FASTNET_ANDROID_KEY_ALIAS=${key_alias}"
    echo "FASTNET_ANDROID_KEY_PASSWORD=${key_password}"
    echo "FASTNET_ANDROID_EXPECTED_CERT_SHA256=${expected_cert_sha256}"
  } >> "$GITHUB_ENV"
fi
