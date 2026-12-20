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


_GOOD_HASH = "sha256:" + "a" * 64
_BAD_WHEEL_URL = (
    "https://buf.build/gen/python/cncf-xds-grpc-python/"
    "cncf_xds_grpc_python-1.86.0.1.20260123205629%2B2456e1dfc066-py3-none-any.whl"
)
_BAD_WHEEL_NAME = _BAD_WHEEL_URL.rsplit("/", 1)[1].replace("%2B", "+")


def test_buf_wheel_without_a_hash_is_reported():
    lock = {
        "package": [
            {
                "name": "cncf-xds-grpc-python",
                "version": "1.86.0",
                "source": _BUF,
                "wheels": [
                    {"url": _BAD_WHEEL_URL, "upload-time": "2026-12-01T01:17:53Z"}
                ],
            }
        ]
    }
    assert find_offenders(lock) == [
        f"cncf-xds-grpc-python 1.86.0: {_BAD_WHEEL_NAME} has no sha256 hash"
    ]


def test_buf_wheels_with_valid_sha256_hashes_are_not_reported():
    lock = {
        "package": [
            {
                "name": "cncf-xds-grpc-python",
                "version": "1.86.0",
                "source": _BUF,
                "wheels": [{"url": _BAD_WHEEL_URL, "hash": _GOOD_HASH}],
                "sdist": {
                    "url": "https://buf.build/gen/python/cncf-xds-grpc-python/cncf_xds_grpc_python-1.86.0.tar.gz",
                    "hash": "sha256:" + "b" * 64,
                },
            }
        ]
    }
    assert find_offenders(lock) == []


def test_buf_wheel_with_a_non_sha256_hash_is_reported():
    lock = {
        "package": [
            {
                "name": "cncf-xds-grpc-python",
                "version": "1.86.0",
                "source": _BUF,
                "wheels": [{"url": _BAD_WHEEL_URL, "hash": "md5:" + "0" * 32}],
            }
        ]
    }
    assert find_offenders(lock) == [
        f"cncf-xds-grpc-python 1.86.0: {_BAD_WHEEL_NAME} has no sha256 hash"
    ]


def test_pypi_wheel_without_a_hash_is_not_reported():
    # Hashes are only required on buf-index packages; PyPI publishes them.
    lock = {
        "package": [
            {
                "name": "cncf-xds-grpc-python",
                "version": "1.86.0",
                "source": _BUF,
                "wheels": [{"url": _BAD_WHEEL_URL, "hash": _GOOD_HASH}],
            },
            {
                "name": "grpcio",
                "version": "1",
                "source": _PYPI,
                "wheels": [
                    {"url": "https://files.pythonhosted.org/grpcio-1-py3-none-any.whl"}
                ],
            },
        ]
    }
    assert find_offenders(lock) == []


def test_buf_sdist_without_a_hash_is_reported():
    sdist_url = (
        "https://buf.build/gen/python/cncf-xds-grpc-python/"
        "cncf_xds_grpc_python-1.86.0.tar.gz"
    )
    lock = {
        "package": [
            {
                "name": "cncf-xds-grpc-python",
                "version": "1.86.0",
                "source": _BUF,
                "sdist": {"url": sdist_url},
                "wheels": [],
            }
        ]
    }
    assert find_offenders(lock) == [
        (
            "cncf-xds-grpc-python 1.86.0: cncf_xds_grpc_python-1.86.0.tar.gz"
            " has no sha256 hash"
        )
    ]


def test_main_prints_the_pin_command_when_hashes_are_missing(tmp_path, capsys):
    lock_path = tmp_path / "uv.lock"
    lock_path.write_text(
        "[[package]]\n"
        'name = "cncf-xds-grpc-python"\n'
        'version = "1.86.0"\n'
        f'source = {{ registry = "{BUF_INDEX}" }}\n'
        "wheels = [\n"
        f'    {{ url = "{_BAD_WHEEL_URL}" }},\n'
        "]\n"
    )
    import scripts.check_lock_sources as checker

    assert checker.main(str(lock_path)) == 1
    err = capsys.readouterr().err
    assert (
        "python3 -I scripts/pin_buf_hashes.py uv.lock"
        " --known <(git show origin/main:uv.lock)" in err
    )
