"""Compile validated policy YAML into one Cedar policy set and evaluate it."""

import json
import logging
import re
from pathlib import Path
from types import MappingProxyType
from typing import NamedTuple

from cedarpy import PolicySet, is_authorized, validate_policies

from .policy_facts import FIELDS
from .policy_files import Application, Rule, read_bundle, valid_host

LOG = logging.getLogger(__name__)

# Optional decimal port in 1-65535 without leading zeros; the range is checked below.
AUTHORITY = re.compile(r"([a-zA-Z0-9.-]+)(?::(0|[1-9][0-9]{0,4}))?")

SCHEMA = (
    """
entity User;
entity App;
action "access" appliesTo {
    principal: [User], resource: [App],
    context: {verified: Bool, host: String, path: String,
"""
    + ", ".join(f"{field}: Set<String>" for field in FIELDS)
    + "}};"
)


def _compile_rule(name: str, app: Application, rule: Rule) -> str:
    """Emit one Cedar policy from validated fields and literals only."""
    clauses = [f"context.host == {json.dumps(app.host)}"]
    if not rule.public:
        clauses.append("context.verified")
    if rule.path is not None:
        clauses.append(f"context.path == {json.dumps(rule.path)}")
    for field, values in sorted(rule.match.items()):
        clauses.append(f"context.{field}.containsAny({json.dumps(values)})")
    return (
        f'@id("{rule.id}") {rule.effect}(principal, action == Action::"access", '
        f'resource == App::"{name}") when {{ ' + " && ".join(clauses) + " };"
    )


class Decision(NamedTuple):
    """Host-selected application: `response` is None when policy denies."""

    name: str = ""
    response: str | None = None


class Engine:
    """One immutable compiled snapshot of a policy directory."""

    def __init__(self, directory: Path):
        bundle, self.digest = read_bundle(directory)
        self.apps = MappingProxyType(bundle.applications)
        self._groups = {
            name: frozenset(members) for name, members in bundle.groups.items()
        }
        source = "\n".join(
            _compile_rule(name, app, rule)
            for name, app in self.apps.items()
            for rule in app.rules
        )
        checked = validate_policies(source, SCHEMA)
        if not checked.validation_passed:
            raise ValueError([str(e) for e in checked.errors])
        self.policies = PolicySet.from_str(source)
        # read_bundle guarantees unique, lowercase policy hosts.
        self._by_host = {app.host: (name, app) for name, app in self.apps.items()}

    def decide(
        self, host: str, path: str, facts: dict[str, list[str]] | None
    ) -> Decision:
        """Select by normalized hostname. Only a permit carries a response."""
        authority = AUTHORITY.fullmatch(host) if isinstance(host, str) else None
        if authority is None:
            return Decision()
        hostname = authority[1].lower()
        if not valid_host(hostname):
            return Decision()
        port = authority[2]
        if port and not 1 <= int(port) <= 65535:
            return Decision()
        match = self._by_host.get(hostname)
        if match is None:
            return Decision()
        name, app = match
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
                return Decision(name)
            uid = ids[0]
            context.update({key: facts[key] for key in FIELDS if key in facts})
            context["group"] = [
                g for g, members in self._groups.items() if uid in members
            ]
        context.update(verified=facts is not None, host=hostname, path=path)
        request = {
            "principal": {"type": "User", "id": uid},
            "action": {"type": "Action", "id": "access"},
            "resource": {"type": "App", "id": name},
            "context": context,
        }
        try:
            result = is_authorized(request, self.policies, [])
        except Exception:
            LOG.exception("Cedar evaluation failed for %s", name)
            return Decision(name)
        if result.diagnostics.errors:
            LOG.error("Cedar evaluation errors for %s", name)
            return Decision(name)
        return Decision(name, app.response if result.allowed else None)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Preflight a policy directory.")
    parser.add_argument("directory", type=Path)
    try:
        engine = Engine(parser.parse_args().directory)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(engine.digest, *sorted(engine.apps))
