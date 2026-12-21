"""Hostname selection, policy enforcement and mandatory-POLICY_DIR behavior
through AuthorizationService.Check.

Cedar-mode tests run against `ha_config` (the session policy snapshot). Cedar
policy enforcement is mandatory: every servicer here loads a policy directory
at startup, and an empty, missing or malformed directory is fatal.
"""

from dataclasses import replace

import pytest
import yaml
from envoy.service.auth.v3 import external_auth_pb2
from google.rpc import code_pb2

from envoy_authz.grpc_service import AuthorizationService

# ---- Cedar enforcement: hostname selection and plugin dispatch ----


def test_no_builtin_metrics_exception(
    ha_config, check_request, service_policy, tmp_path
):
    """Removing the public `scrape` rule must close anonymous metrics access
    with no code change — the old hardcoded Frigate host/path branch is gone."""
    doc = yaml.safe_load((service_policy / "service.yaml").read_text())
    doc["hosts"]["frigate.apps.somemissing.info"]["rules"].pop()
    (tmp_path / "local.yaml").write_text(yaml.safe_dump(doc))
    settings = ha_config.settings.model_copy(update={"policy_dir": str(tmp_path)})
    service = AuthorizationService(replace(ha_config, settings=settings))
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/api/metrics",
        source_address="10.1.2.3",
    )
    assert service.Check(req, None).denied_response.status.code == 403


@pytest.mark.parametrize("context_app", ["", "missing", "other"])
def test_conflicting_context_and_header_are_ignored(
    ha_config, check_request, trusted_client_cert_pem, frigate_secret, context_app
):
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
        headers={"application": "other"},
    )
    if context_app:
        req.attributes.context_extensions["application"] = context_app
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.OK
    assert [
        h.header.value
        for h in resp.ok_response.headers
        if h.header.key == "X-Proxy-Secret"
    ] == [frigate_secret]


def test_context_and_header_cannot_grant_unknown_host(
    ha_config, check_request, trusted_client_cert_pem
):
    """A context extension and header naming a real application cannot make an
    unregistered host resolve to it."""
    req = check_request(
        host="no-such.example.test",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
        headers={
            "application": "frigate",
            "x-forwarded-host": "frigate.apps.somemissing.info",
        },
    )
    req.attributes.context_extensions["application"] = "frigate"
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert not resp.HasField("ok_response")


def test_passthrough_cannot_be_redirected_to_credential_profile(
    ha_config, check_request, trusted_client_cert_pem
):
    req = check_request(
        host="OTHER.EXAMPLE.COM:443",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
        headers={
            "application": "frigate",
            "host": "frigate.apps.somemissing.info",
            "x-forwarded-host": "frigate.apps.somemissing.info",
        },
    )
    req.attributes.context_extensions["application"] = "frigate"
    response = AuthorizationService(ha_config).Check(req, None)
    assert response.HasField("ok_response")
    assert not response.ok_response.headers


@pytest.mark.parametrize(
    "host",
    ["", "frigate.apps.somemissing.info:70000", "frigate .apps.somemissing.info"],
)
def test_invalid_authority_denies_even_on_public_path(ha_config, check_request, host):
    """Normalization failure — not a missing source address — must be the
    reason these deny, so the RFC1918 source is supplied."""
    req = check_request(host=host, path="/api/metrics", source_address="10.1.2.3")
    response = AuthorizationService(ha_config).Check(req, None)
    assert response.denied_response.status.code == 403
    assert not response.HasField("ok_response")


def test_federated_plugin_is_host_selected(
    grpc_servicer, trusted_client_cert_pem, monkeypatch
):
    svc = grpc_servicer.servicer
    marker = external_auth_pb2.CheckResponse()
    monkeypatch.setattr(
        svc._plugins["vikunja"], "handle", lambda *args, **kwargs: marker
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=trusted_client_cert_pem,
        headers={"application": "frigate"},
    )
    req.attributes.context_extensions["application"] = "frigate"
    assert svc.Check(req, None) is marker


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
    doc["hosts"]["vikunja.example.com"]["rules"].append(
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

    monkeypatch.setattr(svc._plugins["vikunja"], "handle", unexpected)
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
        source_address="10.1.2.3",
    )
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert not resp.HasField("ok_response")
    leaked = {h.header.key for h in resp.denied_response.headers}
    assert "X-Proxy-Secret" not in leaked


@pytest.mark.parametrize(
    "path, cert",
    [("/api/events", None), ("/api/metrics", "not-a-cert")],
    ids=["policy-denied", "invalid-cert"],
)
def test_denied_or_invalid_cert_never_invokes_plugin(
    ha_config, check_request, path, cert, monkeypatch
):
    svc = AuthorizationService(ha_config)

    def unexpected(*args, **kwargs):
        pytest.fail("plugin ran without a Cedar permit")

    monkeypatch.setattr(svc._plugins["frigate_proxy"], "handle", unexpected)
    req = check_request(
        host="frigate.apps.somemissing.info",
        path=path,
        client_cert_pem=cert,
    )
    resp = svc.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == 403
    assert not resp.HasField("ok_response")


def test_unexpected_plugin_failure_denies(
    ha_config, check_request, trusted_client_cert_pem, monkeypatch
):
    svc = AuthorizationService(ha_config)

    def boom(*args, **kwargs):
        raise RuntimeError("plugin bug")

    monkeypatch.setattr(svc._plugins["frigate_proxy"], "handle", boom)
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
    )
    resp = svc.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == 403
    assert resp.denied_response.body == '{"error": "Unauthorized"}'
    assert not resp.HasField("ok_response")


def test_omitted_plugin_defaults_to_passthrough(
    ha_config, check_request, service_policy, tmp_path, trusted_client_cert_pem
):
    root = tmp_path / "policy.d"
    root.mkdir()
    doc = yaml.safe_load((service_policy / "service.yaml").read_text())
    doc["hosts"]["home.apps.somemissing.info"].pop("plugin")
    (root / "policy.yaml").write_text(yaml.safe_dump(doc))
    settings = ha_config.settings.model_copy(update={"policy_dir": str(root)})
    svc = AuthorizationService(replace(ha_config, settings=settings))
    req = check_request(
        host="home.apps.somemissing.info",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
    )
    resp = svc.Check(req, None)
    assert resp.status.code == code_pb2.OK
    assert not resp.ok_response.headers


def test_invalid_bundle_prevents_registration(ha_config, tmp_path):
    """A snapshot without hosts must fail startup, not serve an empty
    policy that denies everything silently."""
    settings = ha_config.settings.model_copy(update={"policy_dir": str(tmp_path)})
    with pytest.raises(ValueError, match="no hosts"):
        AuthorizationService(replace(ha_config, settings=settings))


def test_unbound_proxy_credential_destination_rejected(ha_config):
    """The `frigate_proxy` plugin's host must match the independently configured
    `FRIGATE_PROXY_HOST`, or startup fails: the host binding limits where the
    proxy secret can go but can never authorize a request."""
    settings = ha_config.settings.model_copy(
        update={"frigate_proxy_host": "wrong.example.test"}
    )
    with pytest.raises(ValueError, match="unbound proxy credential destination"):
        AuthorizationService(replace(ha_config, settings=settings))


def test_unbound_federation_destination_rejected(grpc_servicer, tmp_path):
    """The `vikunja` host key must be bound to the provider's host at startup;
    moving the plugin to an unbound hostname fails registration."""
    policy = tmp_path / "policy.d" / "fed.yaml"
    doc = yaml.safe_load(policy.read_text())
    doc["hosts"]["unbound.example.com"] = doc["hosts"].pop("vikunja.example.com")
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


# ---- Cedar enforcement: source_ip end-to-end (PR #82 semantics) ----


@pytest.mark.parametrize("source_address", ["10.0.0.1", "172.16.0.1", "192.168.1.5"])
def test_metrics_allows_rfc1918_sources(
    ha_config, check_request, frigate_secret, source_address
):
    """Every RFC1918 range satisfies the no-cert metrics permit, and the
    Frigate proxy secret is injected with `append` unset."""
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/api/metrics",
        source_address=source_address,
    )
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.OK
    injected = [h for h in resp.ok_response.headers if h.header.key == "X-Proxy-Secret"]
    assert [h.header.value for h in injected] == [frigate_secret]
    assert not injected[0].HasField("append")


@pytest.mark.parametrize(
    "source_address",
    ["203.0.113.7", "172.32.0.1", "::1", "fd00::1234", "not-an-address"],
)
def test_metrics_denies_non_rfc1918_sources(ha_config, check_request, source_address):
    """Public, outside-range, IPv6 and unparseable sources fail closed."""
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/api/metrics",
        source_address=source_address,
    )
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == 403
    assert not resp.HasField("ok_response")


def test_metrics_denies_missing_source_address(ha_config, check_request):
    """A missing downstream source address must not satisfy the permit."""
    req = check_request(host="frigate.apps.somemissing.info", path="/api/metrics")
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED


def test_metrics_with_cert_from_public_source_allowed(
    ha_config, check_request, trusted_client_cert_pem, frigate_secret
):
    """The RFC1918 restriction only gates the anonymous permit; a verified
    certificate authorizes a metrics request from any source address."""
    req = check_request(
        host="frigate.apps.somemissing.info",
        path="/api/metrics",
        client_cert_pem=trusted_client_cert_pem,
        source_address="203.0.113.7",
    )
    resp = AuthorizationService(ha_config).Check(req, None)
    assert resp.status.code == code_pb2.OK
    injected = [h for h in resp.ok_response.headers if h.header.key == "X-Proxy-Secret"]
    assert [h.header.value for h in injected] == [frigate_secret]


# ---- Service certificates are host-scoped ----


def _write_service_policy(root, grants: dict[str, str]) -> None:
    hosts = {
        host: {
            "plugin": "passthrough",
            "rules": [
                {"id": host.split(".")[0], "effect": "permit", "match": {"uid": [uid]}}
            ],
        }
        for host, uid in grants.items()
    }
    root.mkdir(parents=True)
    (root / "service.yaml").write_text(yaml.safe_dump({"version": 1, "hosts": hosts}))


def test_service_certificates_are_host_scoped(
    ha_config,
    check_request,
    sleep_worker_client_cert_pem,
    blackbox_exporter_client_cert_pem,
    tmp_path,
):
    """A service identity is permitted only on the host its grant names; every
    other host — including the other service's host — denies with 403."""
    root = tmp_path / "policy.d"
    _write_service_policy(
        root,
        {
            "ha.apps.somemissing.info": "sleep-worker",
            "rss.nickv.me": "blackbox-exporter",
        },
    )
    settings = ha_config.settings.model_copy(update={"policy_dir": str(root)})
    svc = AuthorizationService(replace(ha_config, settings=settings))

    def check(host, cert_pem):
        req = check_request(host=host, path="/", client_cert_pem=cert_pem)
        return svc.Check(req, None)

    resp = check("ha.apps.somemissing.info", sleep_worker_client_cert_pem)
    assert resp.status.code == code_pb2.OK
    assert not resp.ok_response.headers

    resp = check("rss.nickv.me", blackbox_exporter_client_cert_pem)
    assert resp.status.code == code_pb2.OK
    assert not resp.ok_response.headers

    # Cross-host reuse and unknown hosts all deny.
    for host, cert_pem in [
        ("rss.nickv.me", sleep_worker_client_cert_pem),
        ("ha.apps.somemissing.info", blackbox_exporter_client_cert_pem),
        ("other.example.com", sleep_worker_client_cert_pem),
        ("other.example.com", blackbox_exporter_client_cert_pem),
    ]:
        resp = check(host, cert_pem)
        assert resp.status.code == code_pb2.PERMISSION_DENIED
        assert resp.denied_response.status.code == 403
        assert not resp.HasField("ok_response")


# ---- POLICY_DIR is mandatory: a bad directory is fatal ----


def test_default_policy_dir_is_mandatory(ha_config, monkeypatch):
    """POLICY_DIR is required, with /etc/envoy-authz/policy.d as the shipped
    default; startup fails when that directory is absent."""
    from envoy_authz.config import Settings

    monkeypatch.delenv("POLICY_DIR", raising=False)
    default = Settings.model_fields["policy_dir"].default
    assert default == "/etc/envoy-authz/policy.d"
    settings = ha_config.settings.model_copy(
        update={"policy_dir": "/etc/envoy-authz/policy.d"}
    )
    with pytest.raises((OSError, ValueError)):
        AuthorizationService(replace(ha_config, settings=settings))


@pytest.mark.parametrize("policy_dir", ["", "   "])
def test_empty_policy_dir_fails_startup(ha_config, policy_dir):
    """An empty POLICY_DIR value is a startup failure — silently serving with
    no policy set would mask a broken deployment."""
    settings = ha_config.settings.model_copy(update={"policy_dir": policy_dir})
    with pytest.raises(ValueError, match="empty policy directory"):
        AuthorizationService(replace(ha_config, settings=settings))


def test_missing_policy_directory_fails_startup(ha_config, tmp_path):
    settings = ha_config.settings.model_copy(
        update={"policy_dir": str(tmp_path / "does-not-exist")}
    )
    with pytest.raises((OSError, ValueError)):
        AuthorizationService(replace(ha_config, settings=settings))


def test_malformed_policy_directory_fails_startup(ha_config, tmp_path):
    (tmp_path / "broken.yaml").write_text("hosts: [unclosed")
    settings = ha_config.settings.model_copy(update={"policy_dir": str(tmp_path)})
    with pytest.raises(ValueError):
        AuthorizationService(replace(ha_config, settings=settings))
