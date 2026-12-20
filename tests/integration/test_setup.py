"""Tests for config loading and CRL helpers."""

import pytest
from cryptography import x509
from OpenSSL import crypto

from envoy_authz.config import build_store, configure_crl, verify_client_cert


def test_expired_crl_rejected(expired_crl_pem, ca_cert_pem):
    store = crypto.X509Store()
    store.add_cert(
        crypto.load_certificate(crypto.FILETYPE_PEM, ca_cert_pem.encode()),
    )
    with pytest.raises(ValueError, match="expired"):
        configure_crl(store, expired_crl_pem)


def test_empty_crl_rejected(ca_cert_pem):
    store = crypto.X509Store()
    store.add_cert(
        crypto.load_certificate(crypto.FILETYPE_PEM, ca_cert_pem.encode()),
    )
    with pytest.raises(ValueError, match="empty"):
        configure_crl(store, "")


def test_empty_crl_via_build_store_rejected(ca_cert_pem):
    # HA_CRL explicitly set to an empty string must fail closed, not disable CRL.
    with pytest.raises(ValueError, match="empty"):
        build_store(ca_cert_pem, "")


def test_crl_without_next_update_rejected(crl_pem, ca_cert_pem, monkeypatch):
    # nextUpdate is optional in the CRL syntax; without it there is no expiry
    # to check, so refuse the CRL instead of failing on a None comparison.
    # cryptography's builder always sets nextUpdate, hence the stub.
    class _NoNextUpdate:
        next_update_utc = None

    monkeypatch.setattr(x509, "load_pem_x509_crl", lambda data: _NoNextUpdate())
    with pytest.raises(ValueError, match="nextUpdate"):
        build_store(ca_cert_pem, crl_pem)


def test_valid_crl_rejects_revoked_and_accepts_unrevoked_certs(
    crl_pem, ca_cert_pem, revoked_client_cert_pem, trusted_client_cert_pem
):
    store = build_store(ca_cert_pem, crl_pem)
    assert verify_client_cert(revoked_client_cert_pem, store) is None
    assert verify_client_cert(trusted_client_cert_pem, store) is not None


def test_unconfigured_crl_keeps_check_off(ca_cert_pem, revoked_client_cert_pem):
    # No CRL configured (None): a certificate the CRL would revoke still verifies.
    store = build_store(ca_cert_pem, None)
    assert verify_client_cert(revoked_client_cert_pem, store) is not None


def test_load_config_reads_env(ca_cert_pem, crl_pem, frigate_secret, monkeypatch):
    from envoy_authz.config import load_config

    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.setenv("HA_CRL", crl_pem)
    monkeypatch.setenv("IDP_ISSUER", "https://idp.test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    config = load_config()

    assert config.frigate_proxy_secret == frigate_secret
    assert config.ha_ca_store is not None
    assert config.settings.ha_crl == crl_pem


def test_load_config_without_crl(ca_cert_pem, frigate_secret, monkeypatch):
    from envoy_authz.config import load_config

    monkeypatch.setenv("HA_CA_CERTIFICATE", ca_cert_pem)
    monkeypatch.setenv("FRIGATE_X_PROXY_SECRET", frigate_secret)
    monkeypatch.delenv("HA_CRL", raising=False)
    monkeypatch.setenv("IDP_ISSUER", "https://idp.test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    config = load_config()

    assert config.frigate_proxy_secret == frigate_secret
    assert config.settings.ha_crl is None
