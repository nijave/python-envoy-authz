import ipaddress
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
from .federator.providers import provider_for_host
from .plugins import PLUGINS
from .plugins import vikunja as vikunja_plugin
from .plugins.api import Plugin, RequestContext
from .plugins.builtins import FrigateProxyPlugin
from .plugins.vikunja import VikunjaPlugin
from .policy import Engine, normalized_host
from .policy_facts import certificate_facts
from .responses import forbidden, ok

logger = logging.getLogger(__name__)

FRIGATE_HOST = "frigate.apps.somemissing.info"

# RFC1918 private IPv4 ranges. The unauthenticated Frigate /api/metrics bypass
# is only granted to downstream sources inside these networks; anything else
# (public, IPv6, missing/unparseable) must go through the normal cert path.
_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_rfc1918_ipv4(address: str) -> bool:
    """True only for a parseable IPv4 address inside 10/8, 172.16/12 or
    192.168/16. Fails closed: empty, malformed or IPv6 input returns False."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    if not isinstance(parsed, ipaddress.IPv4Address):
        return False
    return any(parsed in network for network in _RFC1918_NETWORKS)


# Avoid logging credentials, forwarded certificates or URLs with OAuth codes.
_LOGGABLE_HEADERS = frozenset(("x-request-id", "content-type", "accept"))

# The raw Envoy path (which includes the query string) is sanitized before it
# reaches any log record or span attribute: the query can carry OAuth codes,
# state and other secrets, and an unbounded path would bloat telemetry. The
# sanitized value is telemetry-only; all decision logic keeps the raw path.
_MAX_LOGGED_PATH_LENGTH = 256
_LOGGED_PATH_ELLIPSIS = "..."


def _sanitize_path(path: str) -> str:
    """Strip the query string and cap the length for logging/tracing."""
    sanitized = path.split("?", 1)[0]
    if len(sanitized) > _MAX_LOGGED_PATH_LENGTH:
        return (
            sanitized[: _MAX_LOGGED_PATH_LENGTH - len(_LOGGED_PATH_ELLIPSIS)]
            + _LOGGED_PATH_ELLIPSIS
        )
    return sanitized


def _record_span(
    *,
    allowed: bool,
    host: str,
    path: str,
    client_cert: x509.Certificate | None,
    public_access: bool | None = None,
    frigate_bypass: bool | None = None,
) -> None:
    """Annotate the current span with the authz decision (best-effort).

    A tracing failure must never affect the decision, so everything here is
    wrapped and swallowed. When telemetry is disabled or the span is sampled
    out, it returns early since the span is not recording.

    Cedar mode records `authz.public_access`; the legacy gate records
    `authz.frigate_metrics_bypass`. The unset flag is simply not emitted.
    """
    span = trace.get_current_span()
    if not span.is_recording():
        return
    try:
        span.set_attribute("authz.allowed", allowed)
        span.set_attribute("authz.host", host)
        span.set_attribute("authz.path", _sanitize_path(path))
        if public_access is not None:
            span.set_attribute("authz.public_access", public_access)
        if frigate_bypass is not None:
            span.set_attribute("authz.frigate_metrics_bypass", frigate_bypass)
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
        policy_dir = config.settings.policy_dir
        if policy_dir is None:
            # Stage 1 opt-in: with no POLICY_DIR the legacy certificate +
            # RFC1918 metrics + Vikunja federation gate stays active, exactly
            # as before Cedar existed. A deliberate, logged configuration
            # state, not a fallback for a broken policy directory.
            self._policy = None
            self._plugins: dict[str, Plugin] = {}
            logger.info(
                "Cedar policy enforcement disabled "
                "(POLICY_DIR unset; legacy certificate gate active)"
            )
            return
        # Load the immutable Cedar snapshot once, before serving. Any startup
        # error here must prevent the process from serving at all — once
        # POLICY_DIR is set there is no fallback to the legacy gate.
        if not policy_dir.strip():
            raise ValueError("empty policy directory")
        self._policy = Engine(Path(policy_dir))
        # Resolve each configured plugin through the static trusted registry
        # and validate host bindings before serving. Bindings only limit where
        # credentials or federation may go; they can never permit a request.
        self._plugins = {}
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
        log_path = _sanitize_path(path)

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

        if self._policy is not None:
            return self._check_cedar(
                request, headers, path, log_path, client_cert, raw_certificate
            )
        return self._check_legacy(request, headers, path, log_path, client_cert)

    def _check_cedar(
        self, request, headers, path, log_path, client_cert, raw_certificate
    ):
        """Policy-driven decision: Cedar selects a plugin, the plugin builds
        the response. Anything the policy did not permit is denied."""
        http = request.attributes.request.http
        plugin_name = None
        # Only an absent certificate can be anonymous, even for public rules:
        # a supplied certificate that fails verification denies.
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
                plugin_name = self._policy.decide(
                    http.host,
                    path,
                    facts,
                    source_address=request.attributes.source.address.socket_address.address,
                )
        _record_span(
            allowed=plugin_name is not None,
            host=normalized_host(http.host) or "",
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

    def _check_legacy(self, request, headers, path, log_path, client_cert):
        """The pre-Cedar gate, isolated here so Stage 3 can delete it in one
        clean sweep once every deployment runs with POLICY_DIR set.

        Behavior (preserved from before the policy engine): a verified client
        certificate allows, plus the no-cert Frigate /api/metrics bypass for
        RFC1918 IPv4 sources. Frigate gets the proxy secret; claimed Vikunja
        hosts get the federation ladder; everything else passes through.
        """
        http = request.attributes.request.http
        host = http.host
        # The no-cert Frigate metrics bypass is restricted to RFC1918 IPv4
        # downstream sources: the Frigate vhost is internet-facing, so an
        # unrestricted bypass would let anonymous internet clients read
        # metrics. Fail closed on a missing/unparseable source address.
        source_address = request.attributes.source.address.socket_address.address
        frigate_metrics_bypass = (
            host == FRIGATE_HOST
            and path == "/api/metrics"
            and _is_rfc1918_ipv4(source_address)
        )
        allowed = frigate_metrics_bypass or (
            # Requests should contain a valid client certificate from the
            # Home Assistant CA
            client_cert is not None
        )

        _record_span(
            allowed=allowed,
            host=host,
            path=log_path,
            frigate_bypass=frigate_metrics_bypass,
            client_cert=client_cert,
        )

        if not allowed:
            logger.info("✗ Denied")
            return forbidden()

        log_extra: dict = {}
        # Parsing is best-effort and must never affect the decision. The
        # parsed identity is reused for subject derivation below so the cert
        # attributes are only walked once per request.
        identity = None
        if client_cert is not None:
            try:
                identity = parse_client_identity(client_cert)
                log_extra["identity"] = identity.model_dump(exclude_none=True)
            except Exception:
                logger.exception("Failed to parse client identity")
        logger.info("✓ Authorized", extra=log_extra)

        def _context() -> RequestContext:
            return RequestContext(
                request=request,
                config=self._config,
                headers=headers,
                path=path,
                client_cert=client_cert,
                identity=identity,
            )

        # For allowed requests to Frigate, add the trusted proxy token header
        # which Frigate looks for to determine if the request is from an
        # authorized proxy. The Frigate path is orthogonal to federation:
        # the federated bearer must NOT be fetched here.
        if host == FRIGATE_HOST:
            return FrigateProxyPlugin().handle(_context())
        elif (
            # Federate only for a host a provider explicitly CLAIMS. An
            # allowlist, not "everything that is not Frigate": otherwise
            # attaching this ext_authz to an unrelated vhost would silently
            # start injecting a Vikunja bearer over that client's own
            # credential. A host no provider claims is allowed through
            # untouched.
            vikunja_plugin._vikunja is not None
            and vikunja_plugin._SESSIONS is not None
            and client_cert is not None
            and provider_for_host(host) is not None
        ):
            return VikunjaPlugin().handle(_context())

        return ok([])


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
