"""Static trusted registry of built-in post-permit plugins."""

from types import MappingProxyType

from envoy_authz.plugins.api import Plugin
from envoy_authz.plugins.builtins import FrigateProxyPlugin, PassthroughPlugin
from envoy_authz.plugins.vikunja import VikunjaPlugin

PLUGINS: MappingProxyType[str, type[Plugin]] = MappingProxyType(
    {
        "passthrough": PassthroughPlugin,
        "frigate_proxy": FrigateProxyPlugin,
        "vikunja": VikunjaPlugin,
    }
)
