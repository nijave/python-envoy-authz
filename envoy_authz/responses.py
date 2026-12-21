"""Shared Envoy CheckResponse builders used after a policy decision."""

from envoy.config.core.v3.base_pb2 import HeaderValueOption
from envoy.service.auth.v3 import external_auth_pb2
from envoy.type.v3 import http_status_pb2
from google.rpc import code_pb2, status_pb2


def ok(headers: list[HeaderValueOption]) -> external_auth_pb2.CheckResponse:
    """The only success response builder; always reached via a policy permit."""
    return external_auth_pb2.CheckResponse(
        status=status_pb2.Status(code=code_pb2.OK),
        ok_response=external_auth_pb2.OkHttpResponse(headers=headers),
    )


def forbidden() -> external_auth_pb2.CheckResponse:
    """Policy-deny shape: gRPC PERMISSION_DENIED, HTTP 403, no credential."""
    return external_auth_pb2.CheckResponse(
        status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
        denied_response=external_auth_pb2.DeniedHttpResponse(
            status=http_status_pb2.HttpStatus(
                code=http_status_pb2.StatusCode.Forbidden
            ),
            body='{"error": "Unauthorized"}',
        ),
    )
