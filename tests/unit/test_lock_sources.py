import tomllib
from pathlib import Path

from scripts.check_lock_sources import BUF_INDEX, find_offenders

_BUF = {"registry": BUF_INDEX}
_PYPI = {"registry": "https://pypi.org/simple"}


def test_repository_lock_takes_every_buf_package_from_buf_build():
    lock_path = Path(__file__).resolve().parents[2] / "uv.lock"
    assert find_offenders(tomllib.loads(lock_path.read_text())) == []


def test_buf_named_package_resolved_from_pypi_is_reported():
    # Dependency confusion: the same name, locked from PyPI.
    lock = {
        "package": [
            {"name": "envoyproxy-envoy-grpc-python", "version": "1", "source": _BUF},
            {
                "name": "cncf-xds-protocolbuffers-python",
                "version": "99",
                "source": _PYPI,
            },
        ]
    }
    assert find_offenders(lock) == [
        "cncf-xds-protocolbuffers-python 99 from https://pypi.org/simple"
    ]


def test_buf_named_package_from_another_index_is_reported():
    lock = {
        "package": [
            {
                "name": "googleapis-googleapis-protocolbuffers-pyi",
                "version": "2",
                "source": {"registry": "https://example.invalid/simple"},
            }
        ]
    }
    assert find_offenders(lock) == [
        "googleapis-googleapis-protocolbuffers-pyi 2 from https://example.invalid/simple"
    ]


def test_buf_named_package_from_a_non_registry_source_is_reported():
    url = {"url": "https://example.invalid/cncf_xds_grpc_python-1-py3-none-any.whl"}
    lock = {
        "package": [{"name": "cncf-xds-grpc-python", "version": "1", "source": url}]
    }
    assert find_offenders(lock) == [
        f"cncf-xds-grpc-python 1 from non-registry source {url!r}"
    ]


def test_buf_index_with_a_trailing_slash_is_accepted():
    lock = {
        "package": [
            {
                "name": "envoyproxy-envoy-grpc-python",
                "version": "1",
                "source": {"registry": BUF_INDEX + "/"},
            }
        ]
    }
    assert find_offenders(lock) == []


def test_pypi_packages_without_buf_names_are_ignored():
    lock = {
        "package": [
            {"name": "envoyproxy-envoy-grpc-python", "version": "1", "source": _BUF},
            {"name": "grpcio", "version": "1", "source": _PYPI},
            {
                "name": "opentelemetry-exporter-otlp-proto-grpc",
                "version": "1",
                "source": _PYPI,
            },
        ]
    }
    assert find_offenders(lock) == []


def test_lock_without_buf_packages_is_reported_rather_than_passing():
    lock = {"package": [{"name": "grpcio", "version": "1", "source": _PYPI}]}
    assert find_offenders(lock) == [
        "no buf.build packages found; has the lock format changed?"
    ]
