"""Behavioral tests for the compiled Cedar policy engine."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from envoy_authz.policy import Engine
from envoy_authz.policy_files import Rule

SAMPLES = Path(__file__).parents[1] / "fixtures/policy.d"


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


def decide(eng, app, who, path="/"):
    return eng.decide(app, eng.apps[app].host, path, who)


def test_uid_device_and_certificate_grants_are_scoped_to_the_bound_application(engine):
    assert decide(engine, "frigate", facts("bob")) == "frigate_proxy"
    assert decide(engine, "frigate", facts("bob", "tablet")) == "frigate_proxy"
    assert decide(engine, "paseo", facts()) == "passthrough"
    assert decide(engine, "paseo", facts("bob")) is None
    assert decide(engine, "paseo", dict(facts(), organization=[])) is None
    assert decide(engine, "vikunja", facts()) == "vikunja"
    assert decide(engine, "frigate", None, "/api/metrics") == "frigate_proxy"
    for path in ("/", "/api/metrics/", "/api/metrics?x=1"):
        assert decide(engine, "frigate", None, path) is None
    assert engine.decide("", "frigate.example.test", "/", facts()) is None
    assert engine.decide("unknown", "frigate.example.test", "/", facts()) is None
    assert engine.decide("frigate", "shell.example.test", "/", facts()) is None


@pytest.mark.parametrize(
    "app,who",
    [
        ("frigate", facts("alice", "tablet")),
        ("vikunja", facts(fingerprint="a" * 64)),
    ],
    ids=["device-forbid", "fingerprint-forbid"],
)
def test_matching_forbid_wins(engine, app, who):
    assert decide(engine, app, who) is None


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
    assert engine.decide("frigate", host, "/", facts()) == expected


def build(tmp_path, apps, groups=None):
    doc = {"version": 1, "applications": apps}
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
            "app": {
                "host": "app.example.test",
                "response": "passthrough",
                "rules": [{"id": "anon", "effect": "permit", "match": match}],
            }
        },
        {"ghost": ["anonymous"]},
    )
    assert engine.decide("app", "app.example.test", "/", None) is None
    assert (
        engine.decide("app", "app.example.test", "/", facts("anonymous"))
        == "passthrough"
    )


def test_move_public_rule_without_code_change(tmp_path):
    for file in SAMPLES.glob("*.yaml"):
        (tmp_path / file.name).write_bytes(file.read_bytes())
    target = tmp_path / "20-apps.yaml"
    doc = yaml.safe_load(target.read_text())
    apps = doc["applications"]
    apps["paseo"]["rules"].append(apps["frigate"]["rules"].pop(0))
    apps["frigate"]["rules"].reverse()
    target.write_text(yaml.safe_dump(doc))
    engine = Engine(tmp_path)
    assert (
        engine.decide("frigate", "frigate.example.test", "/api/metrics", None) is None
    )
    assert (
        engine.decide("paseo", "shell.example.test", "/api/metrics", None)
        == "passthrough"
    )
    assert (
        engine.decide("frigate", "frigate.example.test", "/", facts(device="tablet"))
        is None
    )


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
    assert decide(engine, "frigate", facts()) is None


def test_diagnostics_veto_allow(monkeypatch, engine):
    result = SimpleNamespace(
        allowed=True, diagnostics=SimpleNamespace(errors=["bad expression"])
    )
    monkeypatch.setattr("envoy_authz.policy.is_authorized", lambda *args: result)
    assert decide(engine, "paseo", facts()) is None


def test_compose_policy():
    engine = Engine(Path(__file__).parents[2] / "examples/policy.d")
    assert engine.decide("vikunja", "vikunja.local", "/", facts()) == "vikunja"
    assert engine.decide("vikunja", "vikunja.local", "/", None) is None


def test_invalid_facts_cannot_become_anonymous_on_public_route(engine):
    assert decide(engine, "frigate", {}, "/api/metrics") is None


def test_verified_forbid_overrides_public_permit(engine):
    assert decide(engine, "frigate", facts(device="tablet"), "/api/metrics") is None


def test_empty_rules_compile_to_default_deny(tmp_path):
    engine = build(
        tmp_path,
        {
            "closed": {
                "host": "app.example.test",
                "response": "passthrough",
                "rules": [],
            }
        },
    )
    assert decide(engine, "closed", facts()) is None


def test_selector_alternatives_and_multiple_ous(tmp_path):
    engine = build(
        tmp_path,
        {
            "demo": {
                "host": "app.example.test",
                "response": "passthrough",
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
        decide(engine, "demo", dict(facts(), organizational_unit=["lab", "admin"]))
        == "passthrough"
    )
    assert decide(engine, "demo", facts()) is None
