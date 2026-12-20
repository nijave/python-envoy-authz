import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from envoy_authz.policy_facts import certificate_facts

DOMAIN = "ha.apps.somemissing.info"


def _leaf(
    *,
    common_name: str = "",
    uid: str | None = None,
    duplicate_uid: str | None = None,
    organization: str | None = None,
    organizational_units: list[str] | None = None,
    dns_sans: list[str],
    email_sans: list[str] | None = None,
) -> x509.Certificate:
    """Self-sign arbitrary subject and SAN shapes for extraction tests."""
    now = datetime.datetime.now(datetime.UTC)
    rdns = []
    if common_name:
        rdns.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    if uid is not None:
        rdns.append(x509.NameAttribute(NameOID.USER_ID, uid))
    if duplicate_uid is not None:
        rdns.append(x509.NameAttribute(NameOID.USER_ID, duplicate_uid))
    if organization is not None:
        rdns.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    for ou in organizational_units or []:
        rdns.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    general_names = [x509.DNSName(name) for name in dns_sans]
    general_names.extend(x509.RFC822Name(e) for e in email_sans or [])
    key = Ed25519PrivateKey.generate()
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name(rdns))
        .issuer_name(x509.Name(rdns))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(general_names), critical=False)
        .sign(key, algorithm=None)
    )


def test_same_person_distinct_devices(
    trusted_client_cert_pem, trusted_client_cert_other_device_pem
):
    first, second = [
        x509.load_pem_x509_certificate(p.encode())
        for p in (trusted_client_cert_pem, trusted_client_cert_other_device_pem)
    ]
    a, b = [certificate_facts(c, DOMAIN) for c in (first, second)]
    assert a["uid"] == b["uid"] == ["nick"]
    assert a["device"] == ["trusted-client"]
    assert b["device"] == ["nick-ipad"]
    assert a["sha256"] == [first.fingerprint(hashes.SHA256()).hex()]
    assert a["sha256"] != b["sha256"]
    assert a["organizational_unit"] == []


def test_missing_uid_or_wrong_domain_fails(
    no_uid_client_cert_pem, trusted_client_cert_pem
):
    for pem, domain in [
        (no_uid_client_cert_pem, DOMAIN),
        (trusted_client_cert_pem, "example.org"),
    ]:
        with pytest.raises(ValueError):
            certificate_facts(x509.load_pem_x509_certificate(pem.encode()), domain)


def test_service_certificates_extract_without_person_fields():
    """Service leaves (`sleep-worker`, `blackbox-exporter`) omit surname,
    given_name and email but still carry uid, organization, common_name and
    one in-domain DNS SAN; they must project cleanly."""
    for service in ("sleep-worker", "blackbox-exporter"):
        fqdn = f"{service}.{DOMAIN}"
        cert = _leaf(
            common_name=fqdn,
            uid=service,
            organization="homelab",
            dns_sans=[fqdn],
        )
        facts = certificate_facts(cert, DOMAIN)
        assert facts["uid"] == [service]
        assert facts["device"] == [service]
        assert facts["common_name"] == [fqdn]
        assert facts["organization"] == ["homelab"]
        assert facts["organizational_unit"] == []
        assert facts["sha256"] == [cert.fingerprint(hashes.SHA256()).hex()]


def test_ambiguous_uid_rejected():
    duplicate = _leaf(
        common_name="trusted-client.ha.apps.somemissing.info",
        uid="nick",
        duplicate_uid="other",
        dns_sans=["trusted-client.ha.apps.somemissing.info"],
    )
    with pytest.raises(ValueError):
        certificate_facts(duplicate, DOMAIN)


def test_ambiguous_device_san_rejected():
    fqdn = "trusted-client.ha.apps.somemissing.info"
    for sans in (
        [fqdn, "nick-ipad.ha.apps.somemissing.info"],
        [fqdn, "other.example.org"],
    ):
        cert = _leaf(common_name=fqdn, uid="nick", dns_sans=sans)
        with pytest.raises(ValueError):
            certificate_facts(cert, DOMAIN)


def test_missing_dns_san_rejected():
    cert = _leaf(
        common_name="trusted-client.ha.apps.somemissing.info",
        uid="nick",
        dns_sans=[],
        email_sans=["user@example.com"],
    )
    with pytest.raises(ValueError):
        certificate_facts(cert, DOMAIN)


def test_cn_override_keeps_device_from_san():
    cert = _leaf(
        common_name="office display",
        uid="nick",
        dns_sans=["trusted-client.ha.apps.somemissing.info"],
    )
    facts = certificate_facts(cert, DOMAIN)
    assert facts["device"] == ["trusted-client"]
    assert facts["common_name"] == ["office display"]
    assert facts["uid"] == ["nick"]


def test_organization_and_multiple_ous_project():
    cert = _leaf(
        common_name="trusted-client.ha.apps.somemissing.info",
        uid="nick",
        organization="Homelab",
        organizational_units=["cameras", "ops"],
        dns_sans=["trusted-client.ha.apps.somemissing.info"],
    )
    facts = certificate_facts(cert, DOMAIN)
    assert facts["organization"] == ["Homelab"]
    assert facts["organizational_unit"] == ["cameras", "ops"]


def test_absent_optional_fields_are_empty_sets():
    cert = _leaf(
        common_name="trusted-client.ha.apps.somemissing.info",
        uid="nick",
        dns_sans=["trusted-client.ha.apps.somemissing.info"],
    )
    facts = certificate_facts(cert, DOMAIN)
    assert facts["organization"] == []
    assert facts["organizational_unit"] == []
    assert facts["common_name"] == ["trusted-client.ha.apps.somemissing.info"]


def test_san_case_normalized_to_label():
    fqdn = "Trusted-Client.HA.APPS.SOMEMISSING.INFO"
    cert = _leaf(common_name=fqdn, uid="nick", dns_sans=[fqdn])
    facts = certificate_facts(cert, DOMAIN)
    assert facts["device"] == ["trusted-client"]


def test_malformed_subject_values_rejected():
    fqdn = "trusted-client.ha.apps.somemissing.info"
    for kwargs in (
        {"uid": " nick"},
        {"uid": ""},
        {"uid": "nick\n"},
        {"common_name": fqdn, "uid": "nick", "organization": " padded"},
    ):
        cert = _leaf(dns_sans=[fqdn], **kwargs)
        with pytest.raises(ValueError):
            certificate_facts(cert, DOMAIN)


def test_email_san_alongside_one_dns_san_is_accepted():
    fqdn = "email-client.ha.apps.somemissing.info"
    cert = _leaf(
        common_name=fqdn,
        uid="nick",
        dns_sans=[fqdn],
        email_sans=["user@example.com"],
    )
    facts = certificate_facts(cert, DOMAIN)
    assert facts["device"] == ["email-client"]
