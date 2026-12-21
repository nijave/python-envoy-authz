"""Compile validated policy YAML into one Cedar policy set and evaluate it."""

import ipaddress
import json
import logging
import re
from pathlib import Path
from types import MappingProxyType

from cedarpy import PolicySet, is_authorized, validate_policies

from .policy_facts import FIELDS
from .policy_files import Rule, read_bundle, valid_host

LOG = logging.getLogger(__name__)

# Optional decimal port in 1-65535 without leading zeros; the range is checked below.
AUTHORITY = re.compile(r"([a-zA-Z0-9.-]+)(?::(0|[1-9][0-9]{0,4}))?")

SCHEMA = (
    """
entity User;
entity Host;
action "access" appliesTo {
    principal: [User], resource: [Host],
    context: {verified: Bool, path: String, source_ip?: ipaddr,
"""
    + ", ".join(f"{field}: Set<String>" for field in FIELDS)
    + "}};"
)


def normalized_host(host: object) -> str | None:
    """Return the lowercase hostname of a valid HTTP authority."""
    authority = AUTHORITY.fullmatch(host) if isinstance(host, str) else None
    if authority is None:
        return None
    hostname = authority[1].lower()
    if not valid_host(hostname):
        return None
    port = authority[2]
    if port and not 1 <= int(port) <= 65535:
        return None
    return hostname


def _compile_rule(host: str, rule: Rule) -> str:
    """Emit one Cedar policy from validated fields and literals only."""
    clauses = []
    if rule.match:
        # Every rule with identity selectors applies to verified credentials
        # only: authenticated permits and authenticated forbids alike.
        clauses.append("context.verified")
    if rule.path is not None:
        clauses.append(f"context.path == {json.dumps(rule.path)}")
    if rule.source_ip is not None:
        # Single-argument isInRange joined with ||: compatible with
        # cedarpy 4.12.2. Cedar keeps IPv4 and IPv6 disjoint, so an IPv4
        # CIDR never matches an IPv6 (or IPv4-mapped IPv6) source.
        ranges = " || ".join(
            f"context.source_ip.isInRange(ip({json.dumps(str(ipaddress.ip_network(cidr, strict=True)))}))"
            for cidr in rule.source_ip
        )
        clauses.append(f"context has source_ip && ({ranges})")
    for field, values in sorted(rule.match.items()):
        clauses.append(f"context.{field}.containsAny({json.dumps(values)})")
    return (
        f'@id("{rule.id}") {rule.effect}(principal, action == Action::"access", '
        f"resource == Host::{json.dumps(host)}) when {{ " + " && ".join(clauses) + " };"
    )


class Engine:
    """One immutable compiled snapshot of a policy directory."""

    def __init__(self, directory: Path):
        bundle, self.digest = read_bundle(directory)
        self.hosts = MappingProxyType(bundle.hosts)
        self._groups = {
            name: frozenset(members) for name, members in bundle.groups.items()
        }
        source = "\n".join(
            _compile_rule(host, rule)
            for host, entry in self.hosts.items()
            for rule in entry.rules
        )
        checked = validate_policies(source, SCHEMA)
        if not checked.validation_passed:
            raise ValueError([str(e) for e in checked.errors])
        self.policies = PolicySet.from_str(source)

    def decide(
        self,
        host: str,
        path: str,
        facts: dict[str, list[str]] | None,
        source_address: str | None = None,
    ) -> str | None:
        """Select by normalized hostname. Only a permit carries a plugin."""
        hostname = normalized_host(host)
        if hostname is None:
            return None
        entry = self.hosts.get(hostname)
        if entry is None:
            return None
        uid = "anonymous"
        context = {key: [] for key in FIELDS}
        if facts is not None:
            ids = facts.get("uid")
            if (
                not isinstance(ids, list)
                or len(ids) != 1
                or not isinstance(ids[0], str)
                or not ids[0]
            ):
                return None
            uid = ids[0]
            context.update({key: facts[key] for key in FIELDS if key in facts})
            context["group"] = [
                g for g, members in self._groups.items() if uid in members
            ]
        context.update(verified=facts is not None, path=path)
        # A missing, unparseable, or zone-scoped IPv6 downstream address omits
        # `source_ip` from the context (Cedar's ipaddr rejects `%zone` IDs), so
        # only rules requiring `source_ip` fail closed without poisoning other
        # rules with a Cedar evaluation error.
        if isinstance(source_address, str) and source_address:
            try:
                parsed = ipaddress.ip_address(source_address)
            except ValueError:
                pass
            else:
                if getattr(parsed, "scope_id", None) is None:
                    context["source_ip"] = {"__extn": {"fn": "ip", "arg": str(parsed)}}
        request = {
            "principal": {"type": "User", "id": uid},
            "action": {"type": "Action", "id": "access"},
            "resource": {"type": "Host", "id": hostname},
            "context": context,
        }
        try:
            result = is_authorized(request, self.policies, [])
        except Exception:
            LOG.exception("Cedar evaluation failed for %s", hostname)
            return None
        if result.diagnostics.errors:
            LOG.error("Cedar evaluation errors for %s", hostname)
            return None
        return entry.plugin if result.allowed else None


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Preflight a policy directory.")
    parser.add_argument("directory", type=Path)
    try:
        engine = Engine(parser.parse_args().directory)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(engine.digest, *sorted(engine.hosts))
