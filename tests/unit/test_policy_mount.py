"""Tests for the cross-repository policy mount preflight.

All manifests are synthetic; no external checkout or cluster is required.
"""

import re

import pytest
import yaml

from scripts.check_policy_mount import PolicyMountError, check

FRIGATE_POLICY = """\
version: 1
hosts:
  frigate.example.test:
    plugin: frigate_proxy
    rules:
      - id: scrape
        effect: permit
        public: true
        path: /api/metrics
"""
TASKS_POLICY = """\
version: 1
hosts:
  tasks.example.test:
    plugin: vikunja
    rules: []
"""
ENV = {
    "POLICY_DIR": "/etc/envoy-authz/policy.d",
    "DEVICE_DOMAIN": "devices.example.test",
    "VIKUNJA_HOST": "tasks.example.test",
    "FRIGATE_PROXY_HOST": "frigate.example.test",
}


def configmap(name, data):
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": "projectcontour"},
        "immutable": True,
        "data": data,
    }


def source(name, items):
    return {
        "configMap": {
            "name": name,
            "optional": False,
            "items": [{"key": key, "path": path} for key, path in items],
        }
    }


def deployment(env, sources):
    entries = [{"name": k, "value": v} for k, v in env.items()]
    # The live Deployment wires the CRL as a secret reference; the preflight
    # only requires the variable to exist (value or valueFrom).
    entries.append(
        {
            "name": "HA_CRL",
            "valueFrom": {"secretKeyRef": {"name": "pki-crl", "key": "crl.pem"}},
        }
    )
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "python-envoy-authz", "namespace": "projectcontour"},
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "python-envoy-authz",
                            "env": entries,
                            "volumeMounts": [
                                {
                                    "name": "policy",
                                    "mountPath": env.get(
                                        "POLICY_DIR", "/etc/envoy-authz/policy.d"
                                    ),
                                    "readOnly": True,
                                }
                            ],
                        }
                    ],
                    "volumes": [{"name": "policy", "projected": {"sources": sources}}],
                }
            }
        },
    }


def proxy(
    fqdn,
    *,
    fail_open=None,
    route_disabled=False,
    client_validation=True,
    namespace="projectcontour",
):
    """fail_open=None omits the key (Contour defaults it to false)."""
    auth = {"extensionRef": {"name": "python-envoy-authz", "namespace": namespace}}
    if fail_open is not None:
        auth["failOpen"] = fail_open
    routes = (
        [{"authPolicy": {"disabled": True}}]
        if route_disabled
        else [{"services": [{"name": "backend", "port": 80}]}]
    )
    virtualhost = {"fqdn": fqdn, "authorization": auth}
    if client_validation:
        virtualhost["tls"] = {
            "clientValidation": {
                "caSecret": "upstream-ca",
                "crlSecret": "projectcontour/pki-crl",
            }
        }
    return {
        "apiVersion": "projectcontour.io/v1",
        "kind": "HTTPProxy",
        "metadata": {"name": fqdn},
        "spec": {"virtualhost": virtualhost, "routes": routes},
    }


def stage(tmp_path, *, env=ENV, sources=None, maps=None, proxies=None):
    """Write a synthetic infra checkout and return its root."""
    if sources is None:
        sources = [
            source("authz-a-v1", [("apps.yaml", "10-apps.yaml")]),
            source("authz-b-v1", [("tasks.yaml", "20-tasks.yaml")]),
        ]
    if maps is None:
        maps = {
            "authz-a-v1": {"apps.yaml": FRIGATE_POLICY},
            "authz-b-v1": {"tasks.yaml": TASKS_POLICY},
        }
    (tmp_path / "python-envoy-authz.yaml").write_text(
        yaml.safe_dump(deployment(env, sources))
    )
    (tmp_path / "python-envoy-authz-policies.yaml").write_text(
        yaml.safe_dump_all([configmap(name, data) for name, data in maps.items()])
    )
    for i, doc in enumerate(
        proxies
        if proxies is not None
        else [
            proxy("frigate.example.test"),
            proxy("tasks.example.test"),
        ]
    ):
        (tmp_path / f"proxy-{i}.yaml").write_text(yaml.safe_dump(doc))
    return tmp_path


def drop_deployment_env(root, name):
    """Remove one env entry from the staged Deployment and rewrite the file."""
    manifest = yaml.safe_load((root / "python-envoy-authz.yaml").read_text())
    container = manifest["spec"]["template"]["spec"]["containers"][0]
    container["env"] = [e for e in container["env"] if e["name"] != name]
    (root / "python-envoy-authz.yaml").write_text(yaml.safe_dump(manifest))


def test_stage_passes_with_digest_and_hostnames(tmp_path):
    summary = check(stage(tmp_path)).split()
    assert re.fullmatch(r"[0-9a-f]{64}", summary[0])
    assert summary[1:] == ["frigate.example.test", "tasks.example.test"]


def test_missing_policy_dir_env(tmp_path):
    env = {k: v for k, v in ENV.items() if k != "POLICY_DIR"}
    with pytest.raises(PolicyMountError, match="POLICY_DIR"):
        check(stage(tmp_path, env=env))


def test_missing_ha_crl_env_rejected(tmp_path):
    doc = stage(tmp_path)
    drop_deployment_env(doc, "HA_CRL")
    with pytest.raises(PolicyMountError, match="HA_CRL"):
        check(doc)


@pytest.mark.parametrize(
    "crl_entry",
    [
        {"name": "HA_CRL", "value": ""},
        {"name": "HA_CRL", "value": "   \n\t "},
        {"name": "HA_CRL", "value": None},
        {"name": "HA_CRL"},
        {"name": "HA_CRL", "valueFrom": {}},
    ],
    ids=[
        "empty-literal",
        "whitespace-literal",
        "null-value",
        "bare-entry",
        "empty-ref",
    ],
)
def test_empty_ha_crl_env_rejected(tmp_path, crl_entry):
    root = stage(tmp_path)
    path = root / "python-envoy-authz.yaml"
    docs = list(yaml.safe_load_all(path.read_text()))
    env_list = docs[0]["spec"]["template"]["spec"]["containers"][0]["env"]
    docs[0]["spec"]["template"]["spec"]["containers"][0]["env"] = [
        crl_entry if e["name"] == "HA_CRL" else e for e in env_list
    ]
    path.write_text(yaml.safe_dump_all(docs))
    with pytest.raises(PolicyMountError, match="HA_CRL"):
        check(root)


def test_conflicting_application_context_ignored(tmp_path):
    doc = proxy("tasks.example.test")
    for section in (
        doc["spec"]["virtualhost"]["authorization"],
        doc["spec"]["routes"][0],
    ):
        section["authPolicy"] = {"context": {"application": "frigate"}}
    summary = check(
        stage(tmp_path, proxies=[proxy("frigate.example.test"), doc])
    ).split()
    assert summary[1:] == ["frigate.example.test", "tasks.example.test"]


def test_duplicate_projected_paths(tmp_path):
    sources = [
        source("authz-a-v1", [("apps.yaml", "10-apps.yaml")]),
        source("authz-b-v1", [("tasks.yaml", "10-apps.yaml")]),
    ]
    with pytest.raises(PolicyMountError, match="duplicate projected path"):
        check(stage(tmp_path, sources=sources))


def test_missing_configmap_key(tmp_path):
    sources = [source("authz-a-v1", [("absent.yaml", "10-apps.yaml")])]
    with pytest.raises(PolicyMountError, match="absent.yaml"):
        check(stage(tmp_path, sources=sources))


def test_unmounted_configmap_key(tmp_path):
    maps = {
        "authz-a-v1": {"apps.yaml": FRIGATE_POLICY, "extra.yaml": TASKS_POLICY},
        "authz-b-v1": {"tasks.yaml": TASKS_POLICY},
    }
    with pytest.raises(PolicyMountError, match="unmounted ConfigMap key"):
        check(stage(tmp_path, maps=maps))


def test_route_auth_policy_bypass(tmp_path):
    doc = proxy("tasks.example.test", route_disabled=True)
    with pytest.raises(PolicyMountError, match="route"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_virtualhost_authorization_disabled(tmp_path):
    doc = proxy("tasks.example.test")
    doc["spec"]["virtualhost"]["authorization"]["authPolicy"] = {"disabled": True}
    with pytest.raises(PolicyMountError, match="disabled"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_extra_protected_host_rejected(tmp_path):
    doc = proxy("other.example.test")
    with pytest.raises(PolicyMountError, match="missing from policy"):
        check(
            stage(
                tmp_path,
                proxies=[
                    proxy("frigate.example.test"),
                    proxy("tasks.example.test"),
                    doc,
                ],
            )
        )


def test_missing_policy_host_rejected(tmp_path):
    with pytest.raises(PolicyMountError, match="no HTTPProxy for policy hosts"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test")]))


def test_duplicate_protected_host_rejected(tmp_path):
    dup = proxy("tasks.example.test")
    with pytest.raises(PolicyMountError, match="duplicate protected host"):
        check(
            stage(
                tmp_path,
                proxies=[
                    proxy("frigate.example.test"),
                    proxy("tasks.example.test"),
                    dup,
                ],
            )
        )


def test_credential_destination_mismatch(tmp_path):
    env = dict(ENV, FRIGATE_PROXY_HOST="other.example.test")
    with pytest.raises(PolicyMountError, match="credential destination"):
        check(stage(tmp_path, env=env))


def test_fail_open_rejected(tmp_path):
    doc = proxy("tasks.example.test", fail_open=True)
    with pytest.raises(PolicyMountError, match="failOpen"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_explicit_fail_open_false_allowed(tmp_path):
    doc = proxy("tasks.example.test", fail_open=False)
    summary = check(
        stage(tmp_path, proxies=[proxy("frigate.example.test"), doc])
    ).split()
    assert summary[1:] == ["frigate.example.test", "tasks.example.test"]


def test_optional_source_rejected(tmp_path):
    sources = [
        source("authz-a-v1", [("apps.yaml", "10-apps.yaml")]),
        source("authz-b-v1", [("tasks.yaml", "20-tasks.yaml")]),
    ]
    sources[1]["configMap"]["optional"] = True
    with pytest.raises(PolicyMountError, match="optional"):
        check(stage(tmp_path, sources=sources))


def test_missing_client_validation_rejected(tmp_path):
    doc = proxy("tasks.example.test", client_validation=False)
    with pytest.raises(PolicyMountError, match="clientValidation"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_missing_crl_secret_rejected(tmp_path):
    doc = proxy("tasks.example.test")
    del doc["spec"]["virtualhost"]["tls"]["clientValidation"]["crlSecret"]
    with pytest.raises(PolicyMountError, match="crlSecret"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_wrong_extension_namespace_rejected(tmp_path):
    doc = proxy("tasks.example.test", namespace="other")
    with pytest.raises(PolicyMountError, match="namespace"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_writable_mount_rejected(tmp_path):
    doc = stage(tmp_path)
    manifest = yaml.safe_load((doc / "python-envoy-authz.yaml").read_text())
    mount = manifest["spec"]["template"]["spec"]["containers"][0]["volumeMounts"][0]
    del mount["readOnly"]
    (doc / "python-envoy-authz.yaml").write_text(yaml.safe_dump(manifest))
    with pytest.raises(PolicyMountError, match="read-only"):
        check(doc)


def test_sub_path_mount_rejected(tmp_path):
    doc = stage(tmp_path)
    manifest = yaml.safe_load((doc / "python-envoy-authz.yaml").read_text())
    mount = manifest["spec"]["template"]["spec"]["containers"][0]["volumeMounts"][0]
    mount["subPath"] = "policy.d"
    (doc / "python-envoy-authz.yaml").write_text(yaml.safe_dump(manifest))
    with pytest.raises(PolicyMountError, match="read-only directory"):
        check(doc)


def test_unsafe_projected_path_rejected(tmp_path):
    sources = [source("authz-a-v1", [("apps.yaml", "../escape.yaml")])]
    with pytest.raises(PolicyMountError, match="unsafe projected path"):
        check(stage(tmp_path, sources=sources))


def test_invalid_policy_payload_rejected(tmp_path):
    maps = {
        "authz-a-v1": {"apps.yaml": "version: 1\nunknown: true"},
        "authz-b-v1": {"tasks.yaml": TASKS_POLICY},
    }
    with pytest.raises(ValueError, match="invalid policy file"):
        check(stage(tmp_path, maps=maps))


@pytest.mark.parametrize(
    "host_entry",
    [
        "    response: frigate_proxy\n",
        "    plugin: magic\n",
    ],
    ids=["old-response", "unknown-plugin"],
)
def test_invalid_plugin_field_rejected(tmp_path, host_entry):
    policy = (
        "version: 1\n"
        "hosts:\n"
        "  frigate.example.test:\n"
        f"{host_entry}"
        "    rules:\n"
        "      - id: scrape\n"
        "        effect: permit\n"
        "        public: true\n"
        "        path: /api/metrics\n"
    )
    maps = {
        "authz-a-v1": {"apps.yaml": policy},
        "authz-b-v1": {"tasks.yaml": TASKS_POLICY},
    }
    with pytest.raises(ValueError):
        check(stage(tmp_path, maps=maps))


def test_nested_proxy_host_is_detected(tmp_path):
    stage(tmp_path)
    nested = tmp_path / "new-app"
    nested.mkdir()
    extra = proxy("extra.example.test")
    (nested / "proxy.yml").write_text(yaml.safe_dump(extra))
    with pytest.raises(PolicyMountError, match="extra.example.test"):
        check(tmp_path)


@pytest.mark.parametrize(
    "tls",
    [
        None,
        {"clientValidation": {}},
        {"clientValidation": {"caSecret": "ca", "skipClientCertValidation": True}},
    ],
)
def test_client_validation_must_verify(tmp_path, tls):
    doc = proxy("tasks.example.test")
    doc["spec"]["virtualhost"]["tls"] = tls
    with pytest.raises(PolicyMountError, match="clientValidation"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test"), doc]))


def test_federation_destination_mismatch(tmp_path):
    env = dict(ENV, VIKUNJA_HOST="other.example.test")
    with pytest.raises(PolicyMountError, match="credential destination"):
        check(stage(tmp_path, env=env))


def test_projection_requires_explicit_items(tmp_path):
    with pytest.raises(PolicyMountError, match="missing items"):
        check(stage(tmp_path, sources=[{"configMap": {"name": "authz-a-v1"}}]))
