"""Pin sha256 hashes onto the buf.build wheels in a uv lock file.

buf.build's Python index publishes no hashes, so uv.lock records the buf
wheels without one and uv cannot verify the downloaded bytes on install. This
script adds `hash = "sha256:..."` to every buf-index wheel (and sdist) that
lacks one. It reuses the hash from a previous lock (--known) when that url is
already pinned there, keeping an already-pinned wheel pinned to the bytes it
was first pinned to; otherwise it downloads the file and hashes it. A
re-resolve (`uv lock --upgrade`, Renovate lock maintenance) drops the hashes
again, so run this after every lock update and let
scripts/check_lock_sources.py enforce them in CI. Standard library only;
`python3 -I` keeps the script directory off sys.path, so BUF_INDEX is
duplicated here instead of imported from check_lock_sources.
"""

import argparse
import hashlib
import re
import sys
import tomllib
import urllib.request
from pathlib import Path
from urllib.parse import unquote

# Must match scripts.check_lock_sources.BUF_INDEX; see the module docstring.
BUF_INDEX = "https://buf.build/gen/python"

_HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")


def fetch(url: str) -> bytes:
    """Download url and return its bytes. Module-level so tests can stub it."""
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def filename(url: str) -> str:
    """The last path segment of url, URL-unquoted."""
    return unquote(url.rsplit("/", 1)[-1])


def _is_buf_package(package: dict) -> bool:
    source = package.get("source")
    registry = source.get("registry", "") if isinstance(source, dict) else ""
    return registry.rstrip("/") == BUF_INDEX


def _hashable_entries(package: dict) -> list[dict]:
    """Every wheel entry and the sdist table, if present.

    Must stay in step with scripts.check_lock_sources._hashable_entries.
    """
    entries = list(package.get("wheels") or [])
    sdist = package.get("sdist")
    if isinstance(sdist, dict):
        entries.append(sdist)
    return entries


def _unpinned_urls(lock: dict) -> list[str]:
    """Urls of buf-index wheels and sdists in lock that carry no hash."""
    urls = []
    for package in lock.get("package", []):
        if not _is_buf_package(package):
            continue
        for entry in _hashable_entries(package):
            url = entry.get("url")
            if url and not entry.get("hash"):
                urls.append(url)
    return urls


def _known_hashes(paths: list[str]) -> dict[str, str]:
    """url -> sha256 hash for already-pinned buf-index entries in --known
    locks. The first lock that pins a url wins."""
    hashes: dict[str, str] = {}
    for path in paths:
        with open(path, "rb") as handle:
            lock = tomllib.load(handle)
        for package in lock.get("package", []):
            if not _is_buf_package(package):
                continue
            for entry in _hashable_entries(package):
                url = entry.get("url")
                if not isinstance(url, str):
                    continue
                hash_ = entry.get("hash")
                if (
                    url not in hashes
                    and isinstance(hash_, str)
                    and _HASH.fullmatch(hash_)
                ):
                    hashes[url] = hash_
    return hashes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pin sha256 hashes onto the buf.build wheels in a uv lock file."
    )
    parser.add_argument("lock", help="path to the uv lock file (uv.lock)")
    parser.add_argument(
        "--known",
        action="append",
        default=[],
        metavar="OLD_LOCK",
        help=(
            "previous lock file, repeatable; a url hashed there is reused"
            " instead of downloaded, e.g."
            " --known <(git show origin/main:uv.lock)"
        ),
    )
    args = parser.parse_args(argv)

    path = Path(args.lock)
    with open(path, "rb") as handle:
        lock = tomllib.load(handle)
    known = _known_hashes(args.known)

    pinned: list[tuple[str, str, str]] = []
    for url in _unpinned_urls(lock):
        if url in known:
            digest, how = known[url], "known"
        else:
            digest = "sha256:" + hashlib.sha256(fetch(url)).hexdigest()
            how = "downloaded"
        pinned.append((url, digest, how))

    text = path.read_text()
    for url, digest, _ in pinned:
        pattern = re.compile(r'url = "' + re.escape(url) + r'",(?! hash)')
        hits = pattern.findall(text)
        if len(hits) != 1:
            raise ValueError(
                f"expected {url!r} exactly once in {path} as an unpinned"
                f" entry, found {len(hits)}"
            )
        text = pattern.sub(f'url = "{url}", hash = "{digest}",', text, count=1)

    path.write_text(text)
    for url, digest, how in pinned:
        print(f"{filename(url)} {digest} ({how})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
