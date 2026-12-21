"""Extract policy facts strictly from an already verified client certificate."""

import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
UID = re.compile(r"[A-Za-z0-9._-]{1,256}")

FIELDS = (
    "uid",
    "device",
    "common_name",
    "organization",
    "organizational_unit",
    "sha256",
    "group",
)


def certificate_facts(cert: x509.Certificate, domain: str) -> dict[str, list[str]]:
    """Project a verified leaf certificate onto the policy fact sets.

    Raises `ValueError` for a missing or ambiguous USER_ID, malformed
    subject values, or a missing, multiple or out-of-domain DNS SAN. The
    device identity comes from the SAN, never the CN, so a CN override
    only changes `common_name`.
    """

    def values(oid: x509.ObjectIdentifier, *, many: bool = False) -> list[str]:
        items = [a.value for a in cert.subject.get_attributes_for_oid(oid)]
        if (not many and len(items) > 1) or any(
            not isinstance(x, str)
            or not x
            or x != x.strip()
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in x)
            for x in items
        ):
            raise ValueError("invalid or ambiguous subject")
        return items

    uid = values(NameOID.USER_ID)
    if not uid or not UID.fullmatch(uid[0]):
        raise ValueError("invalid uid")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("missing SAN") from exc
    names = san.get_values_for_type(x509.DNSName)
    if len(names) != 1:
        raise ValueError("expected one device DNS SAN")
    device, _, suffix = names[0].lower().partition(".")
    if not LABEL.fullmatch(device) or not suffix or suffix != domain.lower():
        raise ValueError("unexpected device DNS SAN")
    return {
        "uid": uid,
        "device": [device],
        "common_name": values(NameOID.COMMON_NAME),
        "organization": values(NameOID.ORGANIZATION_NAME),
        "organizational_unit": values(NameOID.ORGANIZATIONAL_UNIT_NAME, many=True),
        "sha256": [cert.fingerprint(hashes.SHA256()).hex()],
    }
