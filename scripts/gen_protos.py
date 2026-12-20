"""Compile the vendored Envoy ext_authz .proto files into Python modules.

vendir (see vendir.yml) vendors the .proto sources into proto/. This script
compiles ENTRY_POINTS and every .proto they import, except google/*: protobuf
ships google/protobuf and googleapis-common-protos ships google/rpc, each as
both .proto sources (for protoc) and Python modules (at runtime).

The generated top-level packages (envoy, udpa, xds, validate) are written to
--out, by default the repository root, where `python -m envoy_authz` and
pytest import them. They are git-ignored; regenerate after a proto change:

    uv run python scripts/gen_protos.py

Needs the `codegen` dependency group (grpcio-tools).
"""

import argparse
import importlib.util
import shutil
import sys
import tempfile
from importlib import resources
from pathlib import Path

from google.protobuf import descriptor_pb2
from grpc_tools import protoc

ROOT = Path(__file__).resolve().parents[1]

# vendir.yml directory/content paths, relative to ROOT.
PROTO_ROOTS = ("proto/envoy/api", "proto/xds", "proto/protoc-gen-validate")

# The .proto files whose modules envoy_authz imports.
ENTRY_POINTS = (
    "envoy/service/auth/v3/external_auth.proto",
    "envoy/config/core/v3/base.proto",
    "envoy/type/v3/http_status.proto",
)

# Provided by installed packages; never generated here.
_EXTERNAL_PREFIX = "google/"


def include_paths(root: Path = ROOT) -> list[str]:
    """The vendored roots, then the .proto sources shipped by grpcio-tools
    (google/protobuf) and googleapis-common-protos (google/rpc)."""
    status = importlib.util.find_spec("google.rpc.status_pb2")
    if status is None or status.origin is None:
        raise RuntimeError("googleapis-common-protos is not installed")
    googleapis = Path(status.origin).parents[2]
    grpc_tools_protos = Path(str(resources.files("grpc_tools") / "_proto"))
    return [str(root / p) for p in PROTO_ROOTS] + [
        str(grpc_tools_protos),
        str(googleapis),
    ]


def _protoc(args: list[str], includes: list[str]) -> None:
    argv = ["grpc_tools.protoc", *(f"-I{p}" for p in includes), *args]
    if protoc.main(argv) != 0:
        raise RuntimeError(f"protoc failed: {' '.join(args)}")


def closure(
    entry_points: tuple[str, ...], includes: list[str]
) -> tuple[list[str], list[str]]:
    """(files to generate, files among them that define a gRPC service).

    The entry points plus everything they import, minus google/*, in protoc's
    dependency order.
    """
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "closure.pb"
        _protoc(
            ["--include_imports", f"--descriptor_set_out={out}", *entry_points],
            includes,
        )
        fds = descriptor_pb2.FileDescriptorSet.FromString(out.read_bytes())
    files = [f for f in fds.file if not f.name.startswith(_EXTERNAL_PREFIX)]
    return [f.name for f in files], [f.name for f in files if f.service]


def generate(out: Path, root: Path = ROOT) -> list[str]:
    """Generate the closure into `out` and return the generated .proto names.

    Each generated top-level package in `out` is replaced as a whole, so a file
    that dropped out of the closure does not linger.
    """
    includes = include_paths(root)
    files, services = closure(ENTRY_POINTS, includes)
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        _protoc([f"--python_out={staging}", f"--pyi_out={staging}", *files], includes)
        if services:
            _protoc([f"--grpc_python_out={staging}", *services], includes)
        out.mkdir(parents=True, exist_ok=True)
        for package in sorted({name.split("/", 1)[0] for name in files}):
            target = out / package
            if target.exists():
                shutil.rmtree(target)
            shutil.move(staging / package, target)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT,
        help="directory to write the generated packages to (default: repo root)",
    )
    args = parser.parse_args(argv)
    files = generate(args.out)
    print(f"generated {len(files)} .proto files into {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
