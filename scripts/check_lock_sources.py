"""Fail when a buf.build-generated package in uv.lock comes from another index.

pyproject.toml lists buf.build before PyPI and sets index-strategy to
first-index, so uv never asks PyPI for a name that buf serves. This check is a
second line of defence for the cases that index order does not cover: a
UV_INDEX_STRATEGY or --index-strategy override, a hand-edited lock, and buf
answering 404 for one of its own packages, which makes uv fall through to PyPI.
CI runs this before installing any dependency. Standard library only.
"""

import re
import sys
import tomllib

BUF_INDEX = "https://buf.build/gen/python"

# buf names generated SDKs <owner>-<module>-<plugin>; the plugins in use are
# protocolbuffers/python, protocolbuffers/pyi and grpc/python.
_BUF_NAME = re.compile(r".+-(protocolbuffers-(python|pyi)|grpc-python)")


def find_offenders(lock: dict) -> list[str]:
    """Describe every buf-named package not locked from BUF_INDEX.

    A lock with no buf-named package at all is reported too, so a changed lock
    format cannot make the check pass without checking anything.
    """
    offenders = []
    matched = 0
    for package in lock.get("package", []):
        name = package.get("name", "")
        if not _BUF_NAME.fullmatch(name):
            continue
        matched += 1
        source = package.get("source")
        registry = source.get("registry", "") if isinstance(source, dict) else ""
        if registry.rstrip("/") != BUF_INDEX:
            where = registry or f"non-registry source {source!r}"
            offenders.append(f"{name} {package.get('version')} from {where}")
    if not matched:
        offenders.append("no buf.build packages found; has the lock format changed?")
    return offenders


def main(path: str) -> int:
    with open(path, "rb") as handle:
        offenders = find_offenders(tomllib.load(handle))
    for offender in offenders:
        print(f"{path}: {offender}", file=sys.stderr)
    return 1 if offenders else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "uv.lock"))
