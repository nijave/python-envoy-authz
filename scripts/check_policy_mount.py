"""Cross-repository preflight for the projected policy mount.

Reconstructs the Deployment's projected policy directory from the staged infra
manifests, loads it with the real application loader, and compares the result
against every HTTPProxy that authorizes through this service. Run from the
Python repository against an infra checkout:

    uv run python -m scripts.check_policy_mount /path/to/vmubtkube-a
"""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from envoy_authz.policy import Engine

AUTHZ = "python-envoy-authz"
NAMESPACE = "projectcontour"


class PolicyMountError(ValueError):
    """A staged manifest fails the projected policy mount preflight."""


def _documents(file: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(file.read_text()) if isinstance(d, dict)]


def _require(ok: bool, label: str) -> None:
    if not ok:
        raise PolicyMountError(label)


def _projected_engine(root: Path) -> tuple[Engine, dict[str, str]]:
    """Rebuild the projected policy directory and load it with the real loader."""
    deployments = [
        d
        for d in _documents(root / f"{AUTHZ}.yaml")
        if d.get("kind") == "Deployment" and d.get("metadata", {}).get("name") == AUTHZ
    ]
    _require(
        len(deployments) == 1, "expected exactly one python-envoy-authz Deployment"
    )
    _require(
        deployments[0]["metadata"].get("namespace") == NAMESPACE,
        "unexpected Deployment namespace",
    )
    pod = deployments[0]["spec"]["template"]["spec"]
    containers = [c for c in pod.get("containers", []) if c.get("name") == AUTHZ]
    _require(len(containers) == 1, "expected exactly one python-envoy-authz container")
    container = containers[0]
    env_entries = {e["name"]: e for e in container.get("env", [])}
    env = {name: entry.get("value") for name, entry in env_entries.items()}
    # `HA_CRL` must either come from a non-empty `valueFrom` source (which
    # cannot be read offline) or carry a non-blank literal value; an explicit
    # empty or whitespace literal fails `configure_crl` at startup (PR #81).
    crl_entry = env_entries.get("HA_CRL")
    _require(crl_entry is not None, "missing HA_CRL environment on the Deployment")
    crl_value = crl_entry.get("value")
    crl_from = crl_entry.get("valueFrom")
    has_crl_literal = isinstance(crl_value, str) and bool(crl_value.strip())
    has_crl_from = isinstance(crl_from, dict) and bool(crl_from)
    _require(
        has_crl_literal or has_crl_from,
        "HA_CRL environment must set a non-empty value or valueFrom",
    )
    policy_dir = env.get("POLICY_DIR") or ""
    _require(bool(policy_dir.strip()), "missing POLICY_DIR environment")
    mounts = [
        m for m in container.get("volumeMounts", []) if m.get("mountPath") == policy_dir
    ]
    _require(len(mounts) == 1, f"expected exactly one mount at {policy_dir}")
    mount = mounts[0]
    _require(
        mount.get("readOnly") is True
        and not {"subPath", "subPathExpr"}.intersection(mount),
        "require a read-only directory mount without subPath",
    )
    volumes = [v for v in pod.get("volumes", []) if v.get("name") == mount.get("name")]
    _require(
        len(volumes) == 1 and "projected" in volumes[0],
        "policy volume must be projected",
    )

    maps: dict[str, dict] = {}
    for cm in _documents(root / f"{AUTHZ}-policies.yaml"):
        name = cm.get("metadata", {}).get("name", "")
        _require(
            cm.get("kind") == "ConfigMap"
            and cm.get("metadata", {}).get("namespace") == NAMESPACE
            and cm.get("immutable") is True
            and name not in maps,
            f"invalid or duplicate ConfigMap {name}",
        )
        _require(isinstance(cm.get("data"), dict), f"ConfigMap {name} has no data")
        maps[name] = cm["data"]

    paths: set[str] = set()
    with TemporaryDirectory() as directory:
        projected = Path(directory)
        for ref in volumes[0]["projected"]["sources"]:
            config_map = ref.get("configMap", {})
            name = config_map.get("name", "")
            _require(not config_map.get("optional"), f"optional policy source {name}")
            _require(name in maps, f"unknown policy ConfigMap {name}")
            data = maps[name]
            items = config_map.get("items", [])
            _require(bool(items), f"missing items for ConfigMap {name}")
            unmounted = sorted({i["key"] for i in items} - set(data))
            unprojected = sorted(set(data) - {i["key"] for i in items})
            _require(not unmounted, f"missing ConfigMap key {unmounted} in {name}")
            _require(
                not unprojected, f"unmounted ConfigMap key {unprojected} in {name}"
            )
            for item in items:
                path = item["path"]
                _require(
                    Path(path).name == path and not path.startswith("."),
                    f"unsafe projected path {path}",
                )
                _require(path not in paths, f"duplicate projected path {path}")
                paths.add(path)
                (projected / path).write_text(data[item["key"]])
        engine = Engine(projected)
    return engine, env


def _protected_hosts(root: Path) -> set[str]:
    """Collect the fqdn of every HTTPProxy that authorizes through this service."""
    files = []
    for directory, dirs, filenames in root.walk():
        dirs[:] = [
            d
            for d in dirs
            if not d.startswith(".") and d not in {"vendored", "docs", "local_files"}
        ]
        files.extend(directory / f for f in filenames if f.endswith((".yaml", ".yml")))
    hosts: set[str] = set()
    for file in sorted(files):
        if not file.is_file() or AUTHZ not in file.read_text():
            continue
        for resource in _documents(file):
            if resource.get("kind") != "HTTPProxy":
                continue
            spec = resource.get("spec", {})
            virtual = spec.get("virtualhost") or {}
            auth = virtual.get("authorization") or {}
            if auth.get("extensionRef", {}).get("name") != AUTHZ:
                continue
            _require(
                auth["extensionRef"].get("namespace") == NAMESPACE,
                f"{file.name}: extension namespace must be {NAMESPACE}",
            )
            _require(
                auth.get("failOpen", False) is False,
                f"{file.name}: failOpen must not be true",
            )
            policy = auth.get("authPolicy") or {}
            _require(not policy.get("disabled"), f"{file.name}: authorization disabled")
            fqdn = virtual.get("fqdn")
            _require(
                isinstance(fqdn, str) and bool(fqdn.strip()),
                f"{file.name}: missing virtual host fqdn",
            )
            validation = (virtual.get("tls") or {}).get("clientValidation") or {}
            _require(
                bool(validation.get("caSecret"))
                and not validation.get("skipClientCertValidation"),
                f"{file.name}: require clientValidation",
            )
            _require(
                bool(validation.get("crlSecret")),
                f"{file.name}: clientValidation requires crlSecret",
            )
            _require(
                not spec.get("includes"), f"{file.name}: includes are not inspected"
            )
            _require(
                not any(
                    (r.get("authPolicy") or {}).get("disabled")
                    for r in spec.get("routes", [])
                ),
                f"{file.name}: route authorization disabled",
            )
            _require(fqdn not in hosts, f"{file.name}: duplicate protected host {fqdn}")
            hosts.add(fqdn)
    return hosts


def check(root: Path) -> str:
    """Run the full preflight and return the digest and sorted policy hosts."""
    root = Path(root)
    engine, env = _projected_engine(root)
    hosts = _protected_hosts(root)
    policy_hosts = set(engine.hosts)
    missing = sorted(policy_hosts - hosts)
    extra = sorted(hosts - policy_hosts)
    _require(not missing, f"no HTTPProxy for policy hosts {missing}")
    _require(not extra, f"HTTPProxy hosts missing from policy {extra}")
    for plugin, variable in (
        ("frigate_proxy", "FRIGATE_PROXY_HOST"),
        ("vikunja", "VIKUNJA_HOST"),
    ):
        destinations = [
            host for host, entry in engine.hosts.items() if entry.plugin == plugin
        ]
        expected = [env[variable]] if env.get(variable) else []
        _require(
            destinations == expected,
            f"credential destination for {plugin} must match {variable}",
        )
    return f"{engine.digest} {' '.join(sorted(engine.hosts))}".strip()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "root", type=Path, help="infra checkout containing the staged manifests"
    )
    args = parser.parse_args(argv)
    try:
        print(check(args.root))
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        parser.exit(1, f"policy mount check failed: {exc}\n")


if __name__ == "__main__":
    main()
