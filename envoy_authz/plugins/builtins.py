"""Small built-in plugins with no or static configured behavior."""

from envoy.config.core.v3.base_pb2 import HeaderValue, HeaderValueOption
from envoy.service.auth.v3 import external_auth_pb2

from envoy_authz.config import Config
from envoy_authz.plugins.api import RequestContext
from envoy_authz.responses import ok


class PassthroughPlugin:
    requires_certificate = False

    def validate_binding(self, host: str, config: Config) -> None:
        return None

    def handle(self, context: RequestContext) -> external_auth_pb2.CheckResponse:
        # Preserve the client's own credentials; add nothing.
        return ok([])


class FrigateProxyPlugin:
    requires_certificate = False

    def validate_binding(self, host: str, config: Config) -> None:
        if host != config.settings.frigate_proxy_host:
            raise ValueError("unbound proxy credential destination")

    def handle(self, context: RequestContext) -> external_auth_pb2.CheckResponse:
        # OVERWRITE_IF_EXISTS_OR_ADD with `append` unset: a client-supplied
        # X-Proxy-Secret must never survive (PR #80).
        return ok(
            [
                HeaderValueOption(
                    append_action=HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD,
                    header=HeaderValue(
                        key="X-Proxy-Secret",
                        value=context.config.frigate_proxy_secret,
                    ),
                )
            ]
        )
