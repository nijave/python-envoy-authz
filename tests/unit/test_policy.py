"""Behavioral tests for the compiled Cedar policy engine."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from envoy_authz.policy import Engine
from envoy_authz.policy_files import Rule

SAMPLES = Path(__file__).parents[1] / "fixtures/policy.d"

FRIGATE = "frigate.example.test"
SHELL = "shell.example.test"
TASKS = "tasks.example.test"


def facts(user="alice", device="desktop", fingerprint="b" * 64):
    return {
        "uid": [user],
        "device": [device],
        "sha256": [fingerprint],
        "common_name": [],
        "organization": ["homelab"],
        "organizational_unit": [],
    }


@pytest.fixture(scope="module")
def engine():
    return Engine(SAMPLES)


def decide(eng, host, who, path="/", source=None):
    """Decide for one policy host — the hostname is the only selector."""
    return eng.decide(host, path, who, source)


def test_uid_device_and_certificate_grants_are_scoped_to_the_bound_host(engine):
    assert decide(engine, FRIGATE, facts("bob")) == "frigate_proxy"
    assert decide(engine, FRIGATE, facts("bob", "tablet")) == "frigate_proxy"
    assert decide(engine, SHELL, facts(), "/", "10.0.0.1") == "passthrough"
    assert decide(engine, SHELL, facts("bob"), "/", "10.0.0.1") is None
    assert (
        decide(engine, SHELL, dict(facts(), organization=[]), "/", "10.0.0.1") is None
    )
    # The managed-desktop rule requires source_ip: a missing source denies.
    assert decide(engine, SHELL, facts()) is None
    assert decide(engine, TASKS, facts()) == "vikunja"
    assert decide(engine, FRIGATE, None, "/api/metrics", "10.0.0.1") == "frigate_proxy"
    for path in ("/", "/api/metrics/", "/api/metrics?x=1"):
        assert decide(engine, FRIGATE, None, path, "10.0.0.1") is None
    assert engine.decide("unknown.example.test", "/", facts()) is None
    assert engine.decide("bad host", "/", facts()) is None


@pytest.mark.parametrize(
    "host,who",
    [
        (FRIGATE, facts("alice", "tablet")),
        (TASKS, facts(fingerprint="a" * 64)),
    ],
    ids=["device-forbid", "fingerprint-forbid"],
)
def test_matching_forbid_wins(engine, host, who):
    assert decide(engine, host, who) is None


@pytest.mark.parametrize(
    "host,expected",
    [
        ("frigate.example.test:443", "frigate_proxy"),
        ("frigate.example.test:65535", "frigate_proxy"),
        ("FRIGATE.EXAMPLE.TEST", "frigate_proxy"),
        ("frigate.example.test:0", None),
        ("frigate.example.test:65536", None),
        ("frigate.example.test:0080", None),
        ("frigate.example.test:x", None),
        ("frigate.example.test:", None),
        ("frigate.example.test:-1", None),
        (None, None),
    ],
    ids=[
        "port-443",
        "port-max",
        "case-normalized",
        "port-zero",
        "port-overflow",
        "port-leading-zero",
        "port-alpha",
        "port-empty",
        "port-negative",
        "host-missing",
    ],
)
def test_authority_host_and_port(engine, host, expected):
    assert engine.decide(host, "/", facts()) == expected


def build(tmp_path, hosts, groups=None):
    doc = {"version": 1, "hosts": hosts}
    if groups:
        doc["groups"] = groups
    (tmp_path / "custom.yaml").write_text(yaml.safe_dump(doc))
    return Engine(tmp_path)


@pytest.mark.parametrize(
    "match", [{"uid": ["anonymous"]}, {"group": ["ghost"]}], ids=["uid", "group"]
)
def test_anonymous_cannot_inherit(tmp_path, match):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "plugin": "passthrough",
                "rules": [{"id": "anon", "effect": "permit", "match": match}],
            }
        },
        {"ghost": ["anonymous"]},
    )
    assert engine.decide("app.example.test", "/", None) is None
    assert engine.decide("app.example.test", "/", facts("anonymous")) == "passthrough"


def test_move_public_rule_without_code_change(tmp_path):
    for file in SAMPLES.glob("*.yaml"):
        (tmp_path / file.name).write_bytes(file.read_bytes())
    target = tmp_path / "20-apps.yaml"
    doc = yaml.safe_load(target.read_text())
    hosts = doc["hosts"]
    hosts[SHELL]["rules"].append(hosts[FRIGATE]["rules"].pop(0))
    hosts[FRIGATE]["rules"].reverse()
    target.write_text(yaml.safe_dump(doc))
    engine = Engine(tmp_path)
    assert decide(engine, FRIGATE, None, "/api/metrics", "10.0.0.1") is None
    assert decide(engine, SHELL, None, "/api/metrics", "10.0.0.1") == "passthrough"
    assert decide(engine, FRIGATE, facts(device="tablet")) is None


@pytest.mark.parametrize(
    "selector",
    [
        {"device": ["tablet"]},
        {"uid": []},
        {"uid": ['x");']},
        {"typo": ["bob"]},
        {"sha256": ["abc"]},
    ],
)
def test_bad_selector_rejected(selector):
    with pytest.raises(ValueError):
        Rule(id="bad", effect="permit", match=selector)


def test_evaluator_exception(monkeypatch, engine):
    def crash(*args):
        raise RuntimeError("evaluator crashed")

    monkeypatch.setattr("envoy_authz.policy.is_authorized", crash)
    assert decide(engine, FRIGATE, facts()) is None


def test_diagnostics_veto_allow(monkeypatch, engine):
    result = SimpleNamespace(
        allowed=True, diagnostics=SimpleNamespace(errors=["bad expression"])
    )
    monkeypatch.setattr("envoy_authz.policy.is_authorized", lambda *args: result)
    assert decide(engine, SHELL, facts()) is None


def test_compose_policy():
    engine = Engine(Path(__file__).parents[2] / "examples/policy.d")
    assert engine.decide("vikunja.local", "/", facts()) == "vikunja"
    assert engine.decide("vikunja.local", "/", None) is None


def test_invalid_facts_cannot_become_anonymous_on_public_route(engine):
    assert decide(engine, FRIGATE, {}, "/api/metrics", "10.0.0.1") is None


def test_verified_forbid_overrides_public_permit(engine):
    assert (
        decide(engine, FRIGATE, facts(device="tablet"), "/api/metrics", "10.0.0.1")
        is None
    )


def test_empty_rules_compile_to_default_deny(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "plugin": "passthrough",
                "rules": [],
            }
        },
    )
    assert decide(engine, "app.example.test", facts()) is None


def test_omitted_plugin_defaults_to_passthrough(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "rules": [
                    {
                        "id": "alice",
                        "effect": "permit",
                        "match": {"uid": ["alice"]},
                    }
                ]
            }
        },
    )
    assert decide(engine, "app.example.test", facts()) == "passthrough"


def test_selector_alternatives_and_multiple_ous(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "plugin": "passthrough",
                "rules": [
                    {
                        "id": "staff",
                        "effect": "permit",
                        "match": {
                            "uid": ["bob", "alice"],
                            "organizational_unit": ["ops", "admin"],
                        },
                    }
                ],
            }
        },
    )
    assert (
        decide(
            engine,
            "app.example.test",
            dict(facts(), organizational_unit=["lab", "admin"]),
        )
        == "passthrough"
    )
    assert decide(engine, "app.example.test", facts()) is None


# --- source_ip (Cedar ipaddr) -----------------------------------------------


@pytest.mark.parametrize(
    "source",
    ["10.0.0.1", "172.16.5.5", "192.168.1.20"],
    ids=["ten", "one-seventy-two", "one-nine-two"],
)
def test_rfc1918_ipv4_allows_public_metrics(engine, source):
    assert decide(engine, FRIGATE, None, "/api/metrics", source) == "frigate_proxy"


@pytest.mark.parametrize(
    "source",
    [
        "203.0.113.7",
        "172.32.0.1",
        "::1",
        "fd00::1234",
        "::ffff:10.0.0.1",
        "not-an-address",
        "",
        None,
    ],
    ids=[
        "public-ipv4",
        "outside-one-seventy-two",
        "ipv6-loopback",
        "ipv6-ula",
        "ipv4-mapped-ipv6",
        "malformed",
        "empty",
        "missing",
    ],
)
def test_non_rfc1918_sources_deny_public_metrics(engine, source):
    assert decide(engine, FRIGATE, None, "/api/metrics", source) is None


def test_missing_source_omits_source_ip_and_fails_closed(engine):
    """No source argument at all: the public rule requires source_ip, so the
    request denies cleanly without a diagnostic error."""
    assert decide(engine, FRIGATE, None, "/api/metrics") is None


def test_bare_ipv4_rule_matches_only_that_address(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "rules": [
                    {
                        "id": "one-host",
                        "effect": "permit",
                        "public": True,
                        "path": "/x",
                        "source_ip": ["10.0.0.1"],
                    }
                ]
            }
        },
    )
    assert decide(engine, "app.example.test", None, "/x", "10.0.0.1") == "passthrough"
    assert decide(engine, "app.example.test", None, "/x", "10.0.0.2") is None
    assert decide(engine, "app.example.test", None, "/x", "::ffff:10.0.0.1") is None
    assert decide(engine, "app.example.test", None, "/x") is None


def test_ipv6_cidr_rule_is_disjoint_from_ipv4(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "rules": [
                    {
                        "id": "ula",
                        "effect": "permit",
                        "public": True,
                        "path": "/x",
                        "source_ip": ["fd00::/8"],
                    }
                ]
            }
        },
    )
    assert decide(engine, "app.example.test", None, "/x", "fd00::1234") == "passthrough"
    assert decide(engine, "app.example.test", None, "/x", "fdff::1") == "passthrough"
    assert decide(engine, "app.example.test", None, "/x", "::1") is None
    assert decide(engine, "app.example.test", None, "/x", "10.0.0.1") is None
    assert decide(engine, "app.example.test", None, "/x", "::ffff:10.0.0.1") is None


def test_bare_ipv6_rule_matches_only_that_address(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "rules": [
                    {
                        "id": "loopback",
                        "effect": "permit",
                        "public": True,
                        "path": "/x",
                        "source_ip": ["::1"],
                    }
                ]
            }
        },
    )
    assert decide(engine, "app.example.test", None, "/x", "::1") == "passthrough"
    assert decide(engine, "app.example.test", None, "/x", "::2") is None
    assert decide(engine, "app.example.test", None, "/x", "127.0.0.1") is None


def test_authenticated_rule_with_source_ip_requires_both(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "rules": [
                    {
                        "id": "lan-desktop",
                        "effect": "permit",
                        "source_ip": ["10.0.0.0/8"],
                        "match": {"uid": ["alice"]},
                    }
                ]
            }
        },
    )
    assert decide(engine, "app.example.test", facts(), "/", "10.0.0.1") == "passthrough"
    assert decide(engine, "app.example.test", facts(), "/", "203.0.113.7") is None
    assert decide(engine, "app.example.test", facts(), "/") is None
    assert decide(engine, "app.example.test", facts("bob"), "/", "10.0.0.1") is None
    assert decide(engine, "app.example.test", None, "/", "10.0.0.1") is None


def test_ip_only_forbid_blocks_anonymous_and_authenticated(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "plugin": "passthrough",
                "rules": [
                    {
                        "id": "pub",
                        "effect": "permit",
                        "public": True,
                        "path": "/x",
                    },
                    {"id": "auth", "effect": "permit", "match": {"uid": ["alice"]}},
                    {
                        "id": "ban-lan",
                        "effect": "forbid",
                        "source_ip": ["192.168.0.0/16"],
                    },
                ],
            }
        },
    )
    # Anonymous requests hit the public permit; the IP-only forbid still wins.
    assert decide(engine, "app.example.test", None, "/x", "192.168.1.5") is None
    # Authenticated requests from a blocked IP also deny.
    assert decide(engine, "app.example.test", facts(), "/", "192.168.1.5") is None
    # Non-matching or missing IPs are unaffected.
    assert (
        decide(engine, "app.example.test", None, "/x", "203.0.113.7") == "passthrough"
    )
    assert (
        decide(engine, "app.example.test", facts(), "/", "203.0.113.7") == "passthrough"
    )
    assert decide(engine, "app.example.test", None, "/x") == "passthrough"
    assert decide(engine, "app.example.test", facts(), "/") == "passthrough"


def test_mixed_forbid_requires_match_and_source_ip(tmp_path):
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "plugin": "passthrough",
                "rules": [
                    {
                        "id": "auth",
                        "effect": "permit",
                        "match": {"uid": ["alice", "bob"]},
                    },
                    {
                        "id": "ban-bob-lan",
                        "effect": "forbid",
                        "source_ip": ["10.0.0.0/8"],
                        "match": {"uid": ["bob"]},
                    },
                ],
            }
        },
    )
    # Bob from the LAN: both forbid clauses hold, deny.
    assert decide(engine, "app.example.test", facts("bob"), "/", "10.0.0.1") is None
    # Bob elsewhere: the forbid's source_ip clause fails, permit applies.
    assert (
        decide(engine, "app.example.test", facts("bob"), "/", "203.0.113.7")
        == "passthrough"
    )
    # Alice from the LAN: the forbid's match clause fails, permit applies.
    assert (
        decide(engine, "app.example.test", facts("alice"), "/", "10.0.0.1")
        == "passthrough"
    )


@pytest.mark.parametrize("scoped", ["fe80::1%eth0", "fe80::1%25"])
def test_scoped_ipv6_omits_source_ip_without_poisoning_other_rules(
    tmp_path, scoped, caplog
):
    """Zone-scoped IPv6 addresses are accepted by ipaddress.ip_address() but
    rejected by Cedar's ipaddr parser. Omitting source_ip keeps unscoped IPv6
    working, allows non-source_ip rules without Cedar diagnostic errors, and
    fails closed on rules that require source_ip."""
    engine = build(
        tmp_path,
        {
            "app.example.test": {
                "rules": [
                    {"id": "auth", "effect": "permit", "match": {"uid": ["alice"]}},
                ]
            },
            "ip-only.example.test": {
                "rules": [
                    {
                        "id": "link-local",
                        "effect": "permit",
                        "public": True,
                        "path": "/x",
                        "source_ip": ["fe80::/10"],
                    }
                ]
            },
        },
    )
    caplog.set_level("ERROR", logger="envoy_authz.policy")
    # Unscoped IPv6 succeeds on both non-source_ip and matching source_ip rules.
    assert (
        decide(engine, "app.example.test", facts("alice"), "/", "fe80::1")
        == "passthrough"
    )
    assert (
        decide(engine, "ip-only.example.test", None, "/x", "fe80::1") == "passthrough"
    )
    # Scoped IPv6 still permits non-source_ip rules with no Cedar error,
    # while failing closed on rules requiring source_ip.
    assert (
        decide(engine, "app.example.test", facts("alice"), "/", scoped) == "passthrough"
    )
    assert decide(engine, "ip-only.example.test", None, "/x", scoped) is None
    assert "Cedar evaluation" not in caplog.text
