"""Tests for scripts/pin_buf_hashes.py: the buf wheel hash pinning tool."""

import hashlib
import tomllib
from pathlib import Path

import pytest

import scripts.pin_buf_hashes as pin
from scripts.check_lock_sources import BUF_INDEX
from scripts.pin_buf_hashes import BUF_INDEX as PIN_BUF_INDEX

_FRESH_BYTES = b"buf-wheel-bytes"
_FRESH_HASH = "sha256:" + hashlib.sha256(_FRESH_BYTES).hexdigest()
_KNOWN_HASH = "sha256:" + "b" * 64
_PYPI_HASH = "sha256:" + "c" * 64
_UNPINNED_URL = (
    "https://buf.build/gen/python/cncf-xds-grpc-python/"
    "cncf_xds_grpc_python-1.86.0.1.20260123205629+2456e1dfc066-py3-none-any.whl"
)
_PINNED_URL = (
    "https://buf.build/gen/python/envoyproxy-envoy-grpc-python/"
    "envoyproxy_envoy_grpc_python-1.86.0.1.20261028205545+5c0f5fe1eee2-py3-none-any.whl"
)
_PYPI_URL = "https://files.pythonhosted.org/packages/x/grpcio-1.74.0-py3-none-any.whl"

LOCK_TEXT = f"""\
[[package]]
name = "cncf-xds-grpc-python"
version = "1.86.0.1.20260123205629+2456e1dfc066"
source = {{ registry = "{BUF_INDEX}" }}
wheels = [
    {{ url = "{_UNPINNED_URL}", upload-time = "2026-12-01T01:17:53Z" }},
]

[[package]]
name = "envoyproxy-envoy-grpc-python"
version = "1.86.0.1.20261028205545+5c0f5fe1eee2"
source = {{ registry = "{BUF_INDEX}" }}
wheels = [
    {{ url = "{_PINNED_URL}", hash = "{_KNOWN_HASH}", upload-time = "2026-12-01T01:17:53Z" }},
]

[[package]]
name = "grpcio"
version = "1.74.0"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [
    {{ url = "{_PYPI_URL}", hash = "{_PYPI_HASH}", size = 6074987, upload-time = "2025-07-01T00:00:00.000Z" }},
]
"""

KNOWN_TEXT = f"""\
[[package]]
name = "cncf-xds-grpc-python"
version = "1.86.0.1.20260123205629+2456e1dfc066"
source = {{ registry = "{BUF_INDEX}" }}
wheels = [
    {{ url = "{_UNPINNED_URL}", hash = "{_KNOWN_HASH}", upload-time = "2026-12-01T01:17:53Z" }},
]
"""

ALL_PINNED_TEXT = f"""\
[[package]]
name = "envoyproxy-envoy-grpc-python"
version = "1"
source = {{ registry = "{BUF_INDEX}" }}
wheels = [
    {{ url = "{_PINNED_URL}", hash = "{_KNOWN_HASH}", upload-time = "2026-12-01T01:17:53Z" }},
]

[[package]]
name = "grpcio"
version = "1"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [
    {{ url = "{_PYPI_URL}", hash = "{_PYPI_HASH}", upload-time = "2025-07-01T00:00:00.000Z" }},
]
"""


def _recording_fetch(calls: list[str]):
    def fetch(url: str) -> bytes:
        calls.append(url)
        return _FRESH_BYTES

    return fetch


def _refusing_fetch():
    def fetch(url: str) -> bytes:
        raise AssertionError(f"fetch must not be called, was called for {url}")

    return fetch


def _write_lock(dir_path: Path, text: str) -> Path:
    dir_path.mkdir(parents=True, exist_ok=True)
    lock = dir_path / "uv.lock"
    lock.write_text(text)
    return lock


def test_buf_index_constant_matches_the_checker():
    # python3 -I keeps scripts off sys.path, so pin_buf_hashes duplicates the
    # constant; they must never drift apart.
    assert PIN_BUF_INDEX == BUF_INDEX


def test_missing_hashes_are_downloaded_and_written(tmp_path, monkeypatch, capsys):
    calls: list[str] = []
    monkeypatch.setattr(pin, "fetch", _recording_fetch(calls))
    lock = _write_lock(tmp_path, LOCK_TEXT)

    assert pin.main([str(lock)]) == 0
    assert calls == [_UNPINNED_URL]

    parsed = tomllib.loads(lock.read_text())
    assert parsed["package"][0]["wheels"][0]["hash"] == _FRESH_HASH
    # uv's field order is preserved: url, then the inserted hash, then the rest.
    assert (
        f'    {{ url = "{_UNPINNED_URL}", hash = "{_FRESH_HASH}",'
        ' upload-time = "2026-12-01T01:17:53Z" },'
    ) in lock.read_text()
    assert (
        capsys.readouterr().out
        == f"cncf_xds_grpc_python-1.86.0.1.20260123205629+2456e1dfc066-py3-none-any.whl {_FRESH_HASH} (downloaded)\n"
    )


def test_a_known_lock_hash_is_reused_without_downloading(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pin, "fetch", _refusing_fetch())
    lock = _write_lock(tmp_path, LOCK_TEXT)
    known = _write_lock(tmp_path / "known", KNOWN_TEXT)

    assert pin.main([str(lock), "--known", str(known)]) == 0

    parsed = tomllib.loads(lock.read_text())
    assert parsed["package"][0]["wheels"][0]["hash"] == _KNOWN_HASH
    assert capsys.readouterr().out.endswith(f" {_KNOWN_HASH} (known)\n")


def test_an_already_hashed_entry_is_left_alone(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pin, "fetch", _refusing_fetch())
    lock = _write_lock(tmp_path, ALL_PINNED_TEXT)
    before = lock.read_bytes()

    assert pin.main([str(lock)]) == 0

    assert lock.read_bytes() == before
    assert capsys.readouterr().out == ""


def test_only_the_unpinned_buf_line_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(pin, "fetch", _recording_fetch([]))
    lock = _write_lock(tmp_path, LOCK_TEXT)
    before = lock.read_text().splitlines(keepends=True)

    pin.main([str(lock)])
    after = lock.read_text().splitlines(keepends=True)

    changed = [
        (i, old, new) for i, (old, new) in enumerate(zip(before, after)) if old != new
    ]
    assert len(changed) == 1
    index, old, new = changed[0]
    assert _UNPINNED_URL in old
    pypi_index = next(i for i, line in enumerate(before) if _PYPI_URL in line)
    assert _PYPI_URL in before[pypi_index]
    assert before[index] == new.replace(f' hash = "{_FRESH_HASH}",', "")


def test_a_second_run_is_a_noop(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pin, "fetch", _recording_fetch([]))
    lock = _write_lock(tmp_path, LOCK_TEXT)
    assert pin.main([str(lock)]) == 0
    after_first = lock.read_bytes()
    capsys.readouterr()  # drop the first run's output

    monkeypatch.setattr(pin, "fetch", _refusing_fetch())
    assert pin.main([str(lock)]) == 0
    assert lock.read_bytes() == after_first
    assert capsys.readouterr().out == ""


def test_a_url_that_is_not_exactly_once_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(pin, "fetch", _recording_fetch([]))
    line = f'    {{ url = "{_UNPINNED_URL}", upload-time = "2026-12-01T01:17:53Z" }},\n'
    lock = _write_lock(tmp_path, LOCK_TEXT.replace(line, line + line))
    with pytest.raises(ValueError, match="exactly once"):
        pin.main([str(lock)])
