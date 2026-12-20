"""Fail when a buf.build-generated package in uv.lock comes from another index.

pyproject.toml lists buf.build before PyPI and sets index-strategy to
first-index, so uv never asks PyPI for a name that buf serves. This check is a
second line of defence for the cases that index order does not cover: a
UV_INDEX_STRATEGY or --index-strategy override, a hand-edited lock, and buf
answering 404 for one of its own packages, which makes uv fall through to PyPI.

The check also requires every buf-index wheel (and sdist) in the lock to carry
a `sha256:` hash. buf's index publishes no hashes, so uv writes none, and a
re-resolve drops any we pin by hand; without a hash uv cannot verify the
wheel's bytes on install. Every buf wheel must be pinned, either by
scripts/pin_buf_hashes.py or by uv, before this check passes. CI runs this
before installing any dependency. Standard library only.
"""

import re
import sys
import tomllib
from urllib.parse import unquote

BUF_INDEX = "https://buf.build/gen/python"

# buf names generated SDKs <owner>-<module>-<plugin>; the plugins in use are
# protocolbuffers/python, protocolbuffers/pyi and grpc/python.
_BUF_NAME = re.compile(r".+-(protocolbuffers-(python|pyi)|grpc-python)")
_HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")


def _registry(package: dict) -> str:
    """The package's source registry, or "" when it has none."""
    source = package.get("source")
    return source.get("registry", "") if isinstance(source, dict) else ""


def _hashable_entries(package: dict) -> list[dict]:
    """Every wheel entry and the sdist table, if present."""
    entries = list(package.get("wheels") or [])
    sdist = package.get("sdist")
    if isinstance(sdist, dict):
        entries.append(sdist)
    return entries


def _offender_records(lock: dict) -> list[tuple[str, str]]:
    """(kind, message) for every offence; kind is "source" or "hash"."""
    records = []
    matched = 0
    for package in lock.get("package", []):
        name = package.get("name", "")
        if not _BUF_NAME.fullmatch(name):
            continue
        matched += 1
        registry = _registry(package)
        if registry.rstrip("/") != BUF_INDEX:
            where = registry or f"non-registry source {package.get('source')!r}"
            records.append(("source", f"{name} {package.get('version')} from {where}"))
        for entry in _hashable_entries(package):
            if not _HASH.fullmatch(entry.get("hash") or ""):
                wheel = unquote((entry.get("url") or "").rsplit("/", 1)[-1])
                records.append(
                    (
                        "hash",
                        f"{name} {package.get('version')}: {wheel} has no sha256 hash",
                    )
                )
    if not matched:
        records.append(
            ("source", "no buf.build packages found; has the lock format changed?")
        )
    return records


def find_offenders(lock: dict) -> list[str]:
    """Describe every buf-named package not locked from BUF_INDEX and every
    buf-index wheel or sdist without a sha256 hash.

    A lock with no buf-named package at all is reported too, so a changed lock
    format cannot make the check pass without checking anything.
    """
    return [message for _, message in _offender_records(lock)]


def main(path: str) -> int:
    with open(path, "rb") as handle:
        records = _offender_records(tomllib.load(handle))
    for _, offender in records:
        print(f"{path}: {offender}", file=sys.stderr)
    if any(kind == "hash" for kind, _ in records):
        print(
            "restore the hashes with: python3 -I scripts/pin_buf_hashes.py"
            " uv.lock --known <(git show origin/main:uv.lock)",
            file=sys.stderr,
        )
    return 1 if records else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "uv.lock"))
