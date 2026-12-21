#!/usr/bin/env python3
"""Synchronize workspace crate versions in Cargo.lock and validate publisher keys."""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path

PUBLISHER_MANIFEST = Path(".well-known/fastnet-plugins.json")
PUBLIC_KEY_LEN = 32
VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")
SECTION_RE = re.compile(r"(?m)^\[([^\]]+)\]\s*$")


def decode_publisher_key(value: object) -> bytes:
    """Decode one manifest key into the raw 32-byte Ed25519 public key."""
    if not isinstance(value, str):
        raise ValueError("publisher key must be a string")
    token = "".join(value.split())
    if not token:
        raise ValueError("publisher key must not be empty")
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    errors: list[str] = []
    for encoding, altchars in (
        ("base64", None),
        ("base64url", b"-_"),
    ):
        try:
            raw = base64.b64decode(padded, altchars=altchars, validate=True)
        except Exception as exc:  # noqa: BLE001 - report every accepted encoding
            errors.append(f"{encoding} decode failed: {exc}")
            continue
        if len(raw) == PUBLIC_KEY_LEN:
            return raw
        errors.append(f"{encoding} decoded {len(raw)} bytes, expected {PUBLIC_KEY_LEN}")
    detail = "; ".join(errors)
    raise ValueError(f"publisher key must decode to {PUBLIC_KEY_LEN} raw bytes ({detail})")


def load_publisher_keys(path: Path) -> list[bytes]:
    """Load and validate `.well-known/fastnet-plugins.json`."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"publisher manifest {path} does not exist") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"publisher manifest {path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"publisher manifest {path} must be a JSON object")
    keys = payload.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError(f"publisher manifest {path} must contain a non-empty keys array")
    decoded: list[bytes] = []
    for index, key in enumerate(keys):
        try:
            decoded.append(decode_publisher_key(key))
        except ValueError as exc:
            raise ValueError(f"publisher manifest {path} keys[{index}] is invalid: {exc}") from exc
    return decoded


def validate_publisher_manifest(path: Path) -> None:
    load_publisher_keys(path)


def _sections(text: str) -> dict[str, str]:
    matches = list(SECTION_RE.finditer(text))
    sections: dict[str, str] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        sections[match.group(1).strip()] = text[match.end() : end]
    return sections


def _quoted(section: str, field: str) -> str | None:
    match = re.search(rf'(?m)^{re.escape(field)}\s*=\s*"([^"]+)"\s*$', section)
    if match is None:
        return None
    return match.group(1)


def workspace_release_version(root: Path) -> str:
    manifest = root / "Cargo.toml"
    sections = _sections(manifest.read_text(encoding="utf-8"))
    package = sections.get("workspace.package")
    if package is None:
        raise ValueError(f"{manifest} is missing [workspace.package]")
    version = _quoted(package, "version")
    if version is None or VERSION_RE.fullmatch(version) is None:
        raise ValueError(f"{manifest} workspace.package.version must be semver, got {version!r}")
    return version


def workspace_member_names(root: Path) -> set[str]:
    manifest = root / "Cargo.toml"
    sections = _sections(manifest.read_text(encoding="utf-8"))
    workspace = sections.get("workspace")
    if workspace is None:
        raise ValueError(f"{manifest} is missing [workspace]")
    members_match = re.search(r"(?s)members\s*=\s*\[(.*?)\]", workspace)
    if members_match is None:
        raise ValueError(f"{manifest} is missing workspace members")
    members = re.findall(r'"([^"]+)"', members_match.group(1))
    if not members:
        raise ValueError(f"{manifest} workspace members array is empty")
    names: set[str] = set()
    for member in members:
        member_manifest = root / member / "Cargo.toml"
        if not member_manifest.is_file():
            raise ValueError(f"workspace member {member} has no Cargo.toml")
        package = _sections(member_manifest.read_text(encoding="utf-8")).get("package")
        if package is None:
            raise ValueError(f"{member_manifest} is missing [package]")
        name = _quoted(package, "name")
        if not name:
            raise ValueError(f"{member_manifest} is missing package.name")
        names.add(name)
    return names


def render_synced_lock(lock_text: str, member_names: set[str], version: str) -> str:
    """Return Cargo.lock with path-package versions for workspace members set to `version`."""
    marker = "[[package]]"
    if marker not in lock_text:
        raise ValueError("Cargo.lock has no [[package]] entries")
    head, *blocks = lock_text.split(marker)
    found: set[str] = set()
    rendered: list[str] = [head]
    for block in blocks:
        name_match = re.search(r'(?m)^name = "([^"]+)"\s*$', block)
        version_match = re.search(r'(?m)^version = "([^"]+)"\s*$', block)
        if name_match is None or version_match is None:
            raise ValueError("Cargo.lock package entry is missing name or version")
        name = name_match.group(1)
        has_source = re.search(r"(?m)^source = ", block) is not None
        updated = block
        if name in member_names and not has_source:
            found.add(name)
            updated = (
                block[: version_match.start(1)] + version + block[version_match.end(1) :]
            )
        rendered.append(marker)
        rendered.append(updated)
    missing = member_names - found
    if missing:
        missing_list = ", ".join(sorted(missing))
        raise ValueError(f"Cargo.lock is missing path packages for workspace crates: {missing_list}")
    return "".join(rendered)


def sync_cargo_lock(root: Path, *, check: bool) -> bool:
    """Rewrite Cargo.lock when needed. Return True when it already matched."""
    lock_path = root / "Cargo.lock"
    original = lock_path.read_text(encoding="utf-8")
    updated = render_synced_lock(
        original,
        workspace_member_names(root),
        workspace_release_version(root),
    )
    if updated == original:
        return True
    if check:
        raise ValueError(
            f"Cargo.lock at {lock_path} does not match workspace version "
            f"{workspace_release_version(root)}"
        )
    lock_path.write_bytes(updated.encode("utf-8"))
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero when Cargo.lock would change",
    )
    parser.add_argument(
        "--keys-only",
        action="store_true",
        help="validate .well-known/fastnet-plugins.json and skip Cargo.lock",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        validate_publisher_manifest(root / PUBLISHER_MANIFEST)
        if not args.keys_only:
            sync_cargo_lock(root, check=args.check)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
