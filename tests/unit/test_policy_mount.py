"""Tests for the cross-repository policy mount preflight.

All manifests are synthetic; no external checkout or cluster is required.
"""

import re

import pytest
import yaml

from scripts.check_policy_mount import PolicyMountError, check

FRIGATE_POLICY = """\
version: 1
applications:
  frigate:
    host: frigate.example.test
    response: frigate_proxy
    rules:
      - id: scrape
        effect: permit
        public: true
        path: /api/metrics
"""
TASKS_POLICY = """\
version: 1
applications:
  tasks:
    host: tasks.example.test
    response: vikunja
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
                            "env": [{"name": k, "value": v} for k, v in env.items()],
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
    application,
    *,
    context=True,
    fail_open=False,
    route_auth=False,
    client_validation=True,
    namespace="projectcontour",
):
    auth = {
        "extensionRef": {"name": "python-envoy-authz", "namespace": namespace},
        "failOpen": fail_open,
    }
    if context:
        auth["authPolicy"] = {"context": {"application": application}}
    routes = (
        [{"authPolicy": {"context": {"application": application}}}]
        if route_auth
        else [{"services": [{"name": "backend", "port": 80}]}]
    )
    virtualhost = {"fqdn": fqdn, "authorization": auth}
    if client_validation:
        virtualhost["tls"] = {"clientValidation": {"caSecret": "upstream-ca"}}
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
            proxy("frigate.example.test", "frigate"),
            proxy("tasks.example.test", "tasks"),
        ]
    ):
        (tmp_path / f"proxy-{i}.yaml").write_text(yaml.safe_dump(doc))
    return tmp_path


def test_stage_passes_with_digest_and_bindings(tmp_path):
    summary = check(stage(tmp_path)).split()
    assert re.fullmatch(r"[0-9a-f]{64}", summary[0])
    assert summary[1:] == ["frigate", "tasks"]


def test_missing_policy_dir_env(tmp_path):
    env = {k: v for k, v in ENV.items() if k != "POLICY_DIR"}
    with pytest.raises(PolicyMountError, match="POLICY_DIR"):
        check(stage(tmp_path, env=env))


def test_missing_application_context(tmp_path):
    doc = proxy("tasks.example.test", "tasks", context=False)
    with pytest.raises(PolicyMountError, match="context"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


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
    doc = proxy("tasks.example.test", "tasks", route_auth=True)
    with pytest.raises(PolicyMountError, match="route"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


def test_binding_host_mismatch(tmp_path):
    doc = proxy("other.example.test", "tasks")
    with pytest.raises(PolicyMountError, match="drift"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


def test_credential_destination_mismatch(tmp_path):
    env = dict(ENV, FRIGATE_PROXY_HOST="other.example.test")
    with pytest.raises(PolicyMountError, match="credential destination"):
        check(stage(tmp_path, env=env))


def test_fail_open_rejected(tmp_path):
    doc = proxy("tasks.example.test", "tasks", fail_open=True)
    with pytest.raises(PolicyMountError, match="failOpen"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


def test_optional_source_rejected(tmp_path):
    sources = [
        source("authz-a-v1", [("apps.yaml", "10-apps.yaml")]),
        source("authz-b-v1", [("tasks.yaml", "20-tasks.yaml")]),
    ]
    sources[1]["configMap"]["optional"] = True
    with pytest.raises(PolicyMountError, match="optional"):
        check(stage(tmp_path, sources=sources))


def test_missing_client_validation_rejected(tmp_path):
    doc = proxy("tasks.example.test", "tasks", client_validation=False)
    with pytest.raises(PolicyMountError, match="clientValidation"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


def test_wrong_extension_namespace_rejected(tmp_path):
    doc = proxy("tasks.example.test", "tasks", namespace="other")
    with pytest.raises(PolicyMountError, match="namespace"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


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


def test_nested_application_context_is_required(tmp_path):
    stage(tmp_path)
    nested = tmp_path / "new-app"
    nested.mkdir()
    extra = proxy("extra.example.test", "extra", context=False)
    (nested / "proxy.yml").write_text(yaml.safe_dump(extra))
    with pytest.raises(PolicyMountError, match="missing application context"):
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
    doc = proxy("tasks.example.test", "tasks")
    doc["spec"]["virtualhost"]["tls"] = tls
    with pytest.raises(PolicyMountError, match="clientValidation"):
        check(stage(tmp_path, proxies=[proxy("frigate.example.test", "frigate"), doc]))


def test_federation_destination_mismatch(tmp_path):
    env = dict(ENV, VIKUNJA_HOST="other.example.test")
    with pytest.raises(PolicyMountError, match="credential destination"):
        check(stage(tmp_path, env=env))


def test_projection_requires_explicit_items(tmp_path):
    with pytest.raises(PolicyMountError, match="missing items"):
        check(stage(tmp_path, sources=[{"configMap": {"name": "authz-a-v1"}}]))
