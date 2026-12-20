"""Typed post-permit plugin hook."""

from dataclasses import dataclass
from typing import ClassVar, Protocol

from cryptography import x509
from envoy.service.auth.v3 import external_auth_pb2

from envoy_authz.config import Config
from envoy_authz.identity import ClientIdentity


@dataclass(frozen=True)
class RequestContext:
    """Everything a built-in plugin may need about one permitted request."""

    request: external_auth_pb2.CheckRequest
    config: Config
    headers: dict[str, str]
    path: str
    client_cert: x509.Certificate | None
    identity: ClientIdentity | None


class Plugin(Protocol):
    """One built-in response handler selected by a host's policy entry."""

    requires_certificate: ClassVar[bool]

    def validate_binding(self, host: str, config: Config) -> None:
        """Reject an unbound credential or provider destination at startup."""
        ...

    def handle(self, context: RequestContext) -> external_auth_pb2.CheckResponse:
        """Build the response for an already-permitted request."""
        ...
