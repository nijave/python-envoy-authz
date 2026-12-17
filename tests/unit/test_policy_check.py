"""Policy-gate regressions for `AuthorizationService.Check`.

These tests drive `Check` end to end and pin the contract that replaced the
procedural certificate gate: only a Cedar allow dispatches a response, the
application comes from Contour's context (never a header or the host), a
supplied certificate that fails verification or fact extraction denies even on
a public path, and a denial carries no credential, bootstrap page or OAuth
redirect.
"""

from dataclasses import replace

import pytest
import yaml
from google.rpc import code_pb2

from envoy_authz.grpc_service import AuthorizationService


def test_no_builtin_metrics_exception(
    ha_config, check_request, service_policy, tmp_path
):
    """Removing the public `scrape` rule must close anonymous metrics access
    with no code change — the old hardcoded Frigate host/path branch is gone."""
    doc = yaml.safe_load((service_policy / "service.yaml").read_text())
    doc["applications"]["frigate"]["rules"].pop()
    (tmp_path / "local.yaml").write_text(yaml.safe_dump(doc))
    settings = ha_config.settings.model_copy(update={"policy_dir": str(tmp_path)})
    service = AuthorizationService(replace(ha_config, settings=settings))
    req = check_request(host="frigate.apps.somemissing.info", path="/api/metrics")
    assert service.Check(req, None).denied_response.status.code == 403


@pytest.mark.parametrize("app", ["", "missing", "other"])
def test_no_header_or_host_fallback(
    ha_config, check_request, trusted_client_cert_pem, app
):
    """A spoofed `application` header plus a known host is not enough: only
    Contour's context extension selects the application, so a missing, unknown
    or wrong ID denies even for a verified certificate."""
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
        headers={"application": "frigate"},
    )
    req.attributes.context_extensions.clear()
    if app:
        req.attributes.context_extensions["application"] = app
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert not resp.HasField("ok_response")


@pytest.mark.parametrize(
    "path", ["/api/v1", "/", "/oauth/authorize", "/api/v1/oauth/token"]
)
def test_device_denied_before_federation(
    grpc_servicer, trusted_client_cert_other_device_pem, tmp_path, monkeypatch, path
):
    """A policy forbid denies before any federation work — a device excluded by
    policy cannot reuse an already cached bearer on the API, bootstrap or OAuth
    paths, and the denial carries no credential."""
    root = tmp_path / "policy.d"
    doc = yaml.safe_load((root / "fed.yaml").read_text())
    doc["applications"]["vikunja"]["rules"].append(
        {
            "id": "tablet",
            "effect": "forbid",
            "match": {"uid": ["nick"], "device": ["nick-ipad"]},
        }
    )
    (root / "fed.yaml").write_text(yaml.safe_dump(doc))
    svc = AuthorizationService(grpc_servicer.servicer._config)

    def unexpected(*args, **kwargs):
        pytest.fail("federation ran before policy")

    monkeypatch.setattr(svc, "_federate", unexpected)
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path=path,
        client_cert_pem=trusted_client_cert_other_device_pem,
        bearer="existing-cached-bearer",
    )
    resp = svc.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    denied = resp.denied_response
    assert denied.status.code == 403
    assert denied.body == '{"error": "Unauthorized"}'
    # No credential may ride a denial, whatever the client already presented.
    leaked = {h.header.key for h in denied.headers}
    assert "Authorization" not in leaked
    assert "X-Proxy-Secret" not in leaked


def test_invalid_cert_on_public_path_denied(ha_config, check_request):
    """A supplied certificate that fails verification denies even on a public
    path — only an absent certificate produces an anonymous request, and no
    proxy secret may leak to a rejected client."""
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/api/metrics",
        client_cert_pem="not-a-cert",
    )
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert not resp.HasField("ok_response")
    leaked = {h.header.key for h in resp.denied_response.headers}
    assert "X-Proxy-Secret" not in leaked


def test_invalid_bundle_prevents_registration(ha_config, tmp_path):
    """A snapshot without applications must fail startup, not serve an empty
    policy that denies everything silently."""
    settings = ha_config.settings.model_copy(update={"policy_dir": str(tmp_path)})
    with pytest.raises(ValueError, match="no applications"):
        AuthorizationService(replace(ha_config, settings=settings))


def test_empty_policy_dir_prevents_registration(ha_config):
    settings = ha_config.settings.model_copy(update={"policy_dir": "  "})
    with pytest.raises(ValueError, match="empty policy directory"):
        AuthorizationService(replace(ha_config, settings=settings))


def test_unbound_proxy_credential_destination_rejected(ha_config):
    """The `frigate_proxy` app's host must match the independently configured
    `FRIGATE_PROXY_HOST`, or startup fails: the host binding limits where the
    proxy secret can go but can never authorize a request."""
    settings = ha_config.settings.model_copy(
        update={"frigate_proxy_host": "wrong.example.test"}
    )
    with pytest.raises(ValueError, match="unbound proxy credential destination"):
        AuthorizationService(replace(ha_config, settings=settings))


def test_unbound_federation_destination_rejected(grpc_servicer, tmp_path):
    policy = tmp_path / "policy.d" / "fed.yaml"
    doc = yaml.safe_load(policy.read_text())
    doc["applications"]["vikunja"]["host"] = "unbound.example.com"
    policy.write_text(yaml.safe_dump(doc))
    with pytest.raises(ValueError, match="unbound federation destination"):
        AuthorizationService(grpc_servicer.servicer._config)


def test_missing_uid_denies_even_on_public_path(
    ha_config, check_request, no_uid_client_cert_pem
):
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/api/metrics",
        client_cert_pem=no_uid_client_cert_pem,
    )
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.denied_response.status.code == 403
    assert not resp.HasField("ok_response")
