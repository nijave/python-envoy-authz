import pytest
from pydantic import ValidationError


def test_settings_requires_required_fields(monkeypatch):
    from envoy_authz.config import Settings

    monkeypatch.delenv("FRIGATE_X_PROXY_SECRET", raising=False)
    monkeypatch.delenv("HA_CA_CERTIFICATE", raising=False)
    monkeypatch.delenv("IDP_ISSUER", raising=False)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_federation_settings_are_optional(ca_cert_pem, frigate_secret, monkeypatch):
    """The pre-federation env set (the shipped k8s manifest) must still validate.

    Federation is opt-in: IDP_ISSUER / SECRET_KEY / PROVIDERS_FILE are absent
    there, and their absence must not break startup.
    """
    from envoy_authz.config import Settings

    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    for name in ("IDP_ISSUER", "SECRET_KEY", "PROVIDERS_FILE", "OP_KEY_PATH"):
        monkeypatch.delenv(name, raising=False)

    s = Settings(_env_file=None)
    assert s.idp_issuer is None
    assert s.secret_key is None
    assert s.providers_file is None
    assert s.federation() is None


@pytest.mark.parametrize("missing", ["IDP_ISSUER", "SECRET_KEY", "PROVIDERS_FILE"])
def test_federation_requires_all_three_vars(
    ca_cert_pem, frigate_secret, monkeypatch, missing
):
    """Federation cannot be half-enabled: any one var missing turns it off."""
    from envoy_authz.config import Settings

    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    monkeypatch.setenv("IDP_ISSUER", "https://idp.example.com")
    monkeypatch.setenv("SECRET_KEY", "sign-the-codes")
    monkeypatch.setenv("PROVIDERS_FILE", "providers.yaml")
    monkeypatch.delenv(missing, raising=False)

    assert Settings(_env_file=None).federation() is None


def test_federation_resolves_when_all_three_are_set(
    ca_cert_pem, frigate_secret, monkeypatch
):
    from envoy_authz.config import Settings

    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    monkeypatch.setenv("IDP_ISSUER", "https://idp.example.com")
    monkeypatch.setenv("SECRET_KEY", "sign-the-codes")
    monkeypatch.setenv("PROVIDERS_FILE", "providers.yaml")

    federation = Settings(_env_file=None).federation()
    assert federation is not None
    assert federation.idp_issuer == "https://idp.example.com"
    # Unwrapped from SecretStr so callers do not each reach through it.
    assert federation.secret_key == "sign-the-codes"
    assert federation.providers_file == "providers.yaml"


def test_settings_preserves_env_names_and_defaults(
    ca_cert_pem, frigate_secret, monkeypatch
):
    from envoy_authz.config import Settings

    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    monkeypatch.setenv("IDP_ISSUER", "https://idp.example.com")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.delenv("HA_CRL", raising=False)
    monkeypatch.delenv("GRPC_PORT", raising=False)
    monkeypatch.delenv("HTTP_PORT", raising=False)
    monkeypatch.delenv("POLICY_DIR", raising=False)

    s = Settings()
    assert s.frigate_x_proxy_secret.get_secret_value() == frigate_secret
    assert s.ha_ca_certificate == ca_cert_pem
    assert s.ha_crl is None
    assert s.idp_issuer == "https://idp.example.com"
    assert s.secret_key.get_secret_value() == "test-secret-key"
    # POLICY_DIR is mandatory with a shipped default; there is no None sentinel.
    assert s.policy_dir == "/etc/envoy-authz/policy.d"
    assert s.grpc_port == 5000
    assert s.http_port == 5001
    assert s.code_ttl_seconds == 10


def test_secret_fields_do_not_leak_in_repr(ca_cert_pem, frigate_secret, monkeypatch):
    from envoy_authz.config import Settings

    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    monkeypatch.setenv("IDP_ISSUER", "https://idp.example.com")
    monkeypatch.setenv("SECRET_KEY", "super-secret-value")
    s = Settings()
    rep = repr(s)
    assert "super-secret-value" not in rep
    assert frigate_secret not in rep
