"""Client-certificate authentication on the ext_authz gRPC listener, over real TLS."""

import datetime
from concurrent import futures

import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from grpc_health.v1 import health_pb2, health_pb2_grpc

from envoy_authz import __main__ as main_module
from envoy_authz.config import Config
from envoy_authz.grpc_service import register_services
from tests.conftest import (
    _SERVER_CERT,
    _SERVER_KEY,
    _TRUSTED_CA,
    _TRUSTED_CA_KEY,
    _build_signed_cert,
    _pem_bytes,
    _pem_key,
)


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _ec_pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


# The shapes cert-manager issues for the authz-mtls CA: an ECDSA P-384 CA and an
# ECDSA P-256 client certificate that the CA signs with SHA-384.
_NOW = datetime.datetime.now(datetime.UTC)
_CLIENT_CA_KEY = ec.generate_private_key(ec.SECP384R1())
_CLIENT_CA = (
    x509.CertificateBuilder()
    .subject_name(_name("test-authz-mtls-ca"))
    .issuer_name(_name("test-authz-mtls-ca"))
    .public_key(_CLIENT_CA_KEY.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(_NOW - datetime.timedelta(minutes=1))
    .not_valid_after(_NOW + datetime.timedelta(days=1))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(_CLIENT_CA_KEY, hashes.SHA384())
)
_ENVOY_KEY = ec.generate_private_key(ec.SECP256R1())
_ENVOY_CERT = (
    x509.CertificateBuilder()
    .subject_name(_name("envoy"))
    .issuer_name(_CLIENT_CA.subject)
    .public_key(_ENVOY_KEY.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(_NOW - datetime.timedelta(minutes=1))
    .not_valid_after(_NOW + datetime.timedelta(days=1))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
    )
    .sign(_CLIENT_CA_KEY, hashes.SHA384())
)


def _serve(tmp_path, ha_config, client_ca_pem: bytes | None) -> tuple[grpc.Server, int]:
    key = tmp_path / "tls.key"
    cert = tmp_path / "tls.crt"
    key.write_bytes(_pem_key(_SERVER_KEY))
    cert.write_bytes(_pem_bytes(_SERVER_CERT))
    update = {"tls_key_path": str(key), "tls_cert_path": str(cert)}
    if client_ca_pem is not None:
        ca = tmp_path / "client-ca.crt"
        ca.write_bytes(client_ca_pem)
        update["grpc_client_ca_path"] = str(ca)
    settings = ha_config.settings.model_copy(update=update)
    config = Config(settings=settings, ha_ca_store=ha_config.ha_ca_store)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    health_servicer = register_services(server, config)
    port = server.add_secure_port(
        "[::]:0", main_module._grpc_server_credentials(settings)
    )
    server.start()
    health_servicer.set("", health_pb2.HealthCheckResponse.SERVING)
    return server, port


def _health_status(port: int, **client_credentials) -> int:
    credentials = grpc.ssl_channel_credentials(
        root_certificates=_pem_bytes(_SERVER_CERT), **client_credentials
    )
    options = (("grpc.ssl_target_name_override", "localhost"),)
    with grpc.secure_channel(f"localhost:{port}", credentials, options) as channel:
        response = health_pb2_grpc.HealthStub(channel).Check(
            health_pb2.HealthCheckRequest(), timeout=5
        )
    return response.status


@pytest.fixture
def client_ca_port(tmp_path, ha_config):
    server, port = _serve(tmp_path, ha_config, _pem_bytes(_CLIENT_CA))
    yield port
    server.stop(grace=None)


def test_client_with_a_cert_from_the_client_ca_is_served(client_ca_port):
    status = _health_status(
        client_ca_port,
        private_key=_ec_pem_key(_ENVOY_KEY),
        certificate_chain=_pem_bytes(_ENVOY_CERT),
    )
    assert status == health_pb2.HealthCheckResponse.SERVING


def test_client_without_a_cert_is_rejected(client_ca_port):
    with pytest.raises(grpc.RpcError) as exc:
        _health_status(client_ca_port)
    assert exc.value.code() == grpc.StatusCode.UNAVAILABLE


def test_client_with_a_cert_from_another_ca_is_rejected(client_ca_port):
    # A valid Home Assistant client certificate: the HA CA must not be trusted
    # on this listener, only the dedicated client CA.
    other_key, other_cert = _build_signed_cert(
        "other-client.ha.apps.somemissing.info", _TRUSTED_CA_KEY, _TRUSTED_CA
    )
    with pytest.raises(grpc.RpcError) as exc:
        _health_status(
            client_ca_port,
            private_key=_pem_key(other_key),
            certificate_chain=_pem_bytes(other_cert),
        )
    assert exc.value.code() == grpc.StatusCode.UNAVAILABLE


def test_without_a_client_ca_a_client_without_a_cert_is_served(tmp_path, ha_config):
    # Unset GRPC_CLIENT_CA_PATH keeps today's server-only TLS.
    server, port = _serve(tmp_path, ha_config, None)
    try:
        assert _health_status(port) == health_pb2.HealthCheckResponse.SERVING
    finally:
        server.stop(grace=None)
