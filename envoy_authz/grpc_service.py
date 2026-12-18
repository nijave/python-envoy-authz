import logging
import urllib.parse
from pathlib import Path

import grpc
from cryptography import x509
from envoy.service.auth.v3 import external_auth_pb2_grpc
from grpc_health.v1 import health, health_pb2_grpc
from opentelemetry import trace

from envoy_authz.identity import parse_client_identity

from .config import Config, verify_client_cert
from .plugins import PLUGINS
from .plugins.api import Plugin, RequestContext
from .policy import Engine, normalized_host
from .policy_facts import certificate_facts
from .responses import forbidden

logger = logging.getLogger(__name__)

# Avoid logging credentials, forwarded certificates or URLs with OAuth codes.
_LOGGABLE_HEADERS = frozenset(("x-request-id", "content-type", "accept"))


def _record_span(
    *,
    allowed: bool,
    host: str,
    path: str,
    public_access: bool,
    client_cert: x509.Certificate | None,
) -> None:
    """Annotate the current span with the authz decision (best-effort).

    A tracing failure must never affect the decision. Return early when
    telemetry is disabled or the span is sampled out.
    """
    span = trace.get_current_span()
    if not span.is_recording():
        return
    try:
        span.set_attribute("authz.allowed", allowed)
        span.set_attribute("authz.host", normalized_host(host) or "")
        span.set_attribute("authz.path", path)
        span.set_attribute("authz.public_access", public_access)
        if client_cert is not None:
            identity = parse_client_identity(client_cert).model_dump(exclude_none=True)
            for key, value in identity.items():
                # Skip empty lists; OTel rejects ambiguous empty sequences.
                if isinstance(value, list) and not value:
                    continue
                span.set_attribute(f"authz.identity.{key}", value)
    except Exception:
        logger.exception("Failed to record authz span attributes")


class AuthorizationService(external_auth_pb2_grpc.AuthorizationServicer):
    """Simple Envoy External Authorization Service"""

    def __init__(self, config: Config):
        self._config = config
        # Load the immutable Cedar snapshot once, before serving. Any startup
        # error here must prevent the process from serving at all.
        if not config.settings.policy_dir.strip():
            raise ValueError("empty policy directory")
        self._policy = Engine(Path(config.settings.policy_dir))
        # Resolve each configured plugin through the static trusted registry
        # and validate host bindings before serving. Bindings only limit where
        # credentials or federation may go; they can never permit a request.
        self._plugins: dict[str, Plugin] = {}
        for host, entry in self._policy.hosts.items():
            plugin = self._plugins.get(entry.plugin)
            if plugin is None:
                plugin = PLUGINS[entry.plugin]()
                self._plugins[entry.plugin] = plugin
            plugin.validate_binding(host, config)
        logger.info(
            "Loaded policy digest=%s hosts=%s",
            self._policy.digest,
            sorted(self._policy.hosts),
        )

    def Check(self, request, context):
        """Entry point called by Envoy to authorize a request"""

        headers = dict(request.attributes.request.http.headers)
        path = request.attributes.request.http.path
        log_path = path.partition("?")[0]

        logger.info(
            "Request received",
            extra={
                "host": request.attributes.request.http.host,
                "path": log_path,
                "principal": request.attributes.source.principal,
            },
        )
        # Guarded: the redaction comprehension is an argument expression, so
        # without this check it runs on every request to build a string that
        # INFO-level logging then discards.
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                "Headers: %s",
                {
                    k: v if k.lower() in _LOGGABLE_HEADERS else "***"
                    for k, v in headers.items()
                },
            )

        # Verify the client cert once (if provided) and reuse the result.
        raw_certificate = request.attributes.source.certificate
        client_cert = None
        if raw_certificate:
            client_cert = verify_client_cert(
                urllib.parse.unquote(raw_certificate),
                self._config.ha_ca_store,
            )

        # Only an absent certificate can be anonymous, even for public rules.
        http = request.attributes.request.http
        plugin_name = None
        if not raw_certificate or client_cert is not None:
            try:
                facts = (
                    certificate_facts(client_cert, self._config.settings.device_domain)
                    if client_cert is not None
                    else None
                )
            except ValueError:
                logger.warning("Rejected invalid certificate identity", exc_info=True)
            else:
                plugin_name = self._policy.decide(http.host, path, facts)
        _record_span(
            allowed=plugin_name is not None,
            host=http.host,
            path=log_path,
            public_access=plugin_name is not None and client_cert is None,
            client_cert=client_cert,
        )
        if plugin_name is None:
            logger.info("✗ Denied")
            return forbidden()

        # Dispatch the permitted host's plugin only after the Cedar allow. A
        # plugin cannot grant access or degrade to another one. Identity
        # parsing is best-effort and never affects the decision.
        identity = None
        if client_cert is not None:
            try:
                identity = parse_client_identity(client_cert)
            except Exception:
                logger.exception("Failed to parse client identity")
        logger.info(
            "✓ Authorized",
            extra={"identity": identity.model_dump(exclude_none=True)}
            if identity
            else {},
        )
        plugin = self._plugins.get(plugin_name)
        if plugin is None:
            logger.error("No plugin registered for %r", plugin_name)
            return forbidden()
        try:
            return plugin.handle(
                RequestContext(
                    request=request,
                    config=self._config,
                    headers=headers,
                    path=path,
                    client_cert=client_cert,
                    identity=identity,
                )
            )
        except Exception:
            # Fail closed on an unexpected plugin failure; deliberate
            # downstream 401/503 and direct Envoy responses are returned, not
            # raised, so they are preserved.
            logger.exception("Plugin %r failed after permit", plugin_name)
            return forbidden()


def register_services(server: grpc.Server, config: Config) -> health.HealthServicer:
    """Register the authz + health servicers on `server`.

    Returns the health servicer so the caller can flip SERVING/NOT_SERVING
    around start/stop.
    """
    external_auth_pb2_grpc.add_AuthorizationServicer_to_server(
        AuthorizationService(config), server
    )
    health_servicer = health.HealthServicer()
    health_pb2_grpc.add_HealthServicer_to_server(health_servicer, server)
    return health_servicer
