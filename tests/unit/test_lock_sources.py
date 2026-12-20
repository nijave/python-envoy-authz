import tomllib
from pathlib import Path

from scripts.check_lock_sources import BUF_INDEX, find_offenders

_BUF = {"type": "legacy", "url": BUF_INDEX, "reference": "buf.build"}


def test_repository_lock_takes_every_buf_package_from_buf_build():
    lock_path = Path(__file__).resolve().parents[2] / "poetry.lock"
    assert find_offenders(tomllib.loads(lock_path.read_text())) == []


def test_buf_named_package_resolved_from_pypi_is_reported():
    # Dependency confusion: the same name, locked without the buf source.
    lock = {
        "package": [
            {"name": "envoyproxy-envoy-grpc-python", "version": "1", "source": _BUF},
            {"name": "cncf-xds-protocolbuffers-python", "version": "99"},
        ]
    }
    assert find_offenders(lock) == ["cncf-xds-protocolbuffers-python 99 from PyPI"]


def test_buf_named_package_from_another_index_is_reported():
    other = {"type": "legacy", "url": "https://example.invalid/simple"}
    lock = {
        "package": [
            {
                "name": "googleapis-googleapis-protocolbuffers-pyi",
                "version": "2",
                "source": other,
            }
        ]
    }
    assert find_offenders(lock) == [
        "googleapis-googleapis-protocolbuffers-pyi 2 from https://example.invalid/simple"
    ]


def test_pypi_packages_without_buf_names_are_ignored():
    lock = {
        "package": [
            {"name": "envoyproxy-envoy-grpc-python", "version": "1", "source": _BUF},
            {"name": "grpcio", "version": "1"},
            {"name": "opentelemetry-exporter-otlp-proto-grpc", "version": "1"},
        ]
    }
    assert find_offenders(lock) == []


def test_lock_without_buf_packages_is_reported_rather_than_passing():
    assert find_offenders({"package": [{"name": "grpcio", "version": "1"}]}) == [
        "no buf.build packages found; has the lock format changed?"
    ]
