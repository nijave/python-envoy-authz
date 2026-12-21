import textwrap
from pathlib import Path

import pytest

from envoy_authz.policy_files import read_bundle

SAMPLES = Path(__file__).parents[1] / "fixtures/policy.d"
GROUPS = (SAMPLES / "10-groups.yaml").read_bytes()
APPS = (SAMPLES / "20-apps.yaml").read_bytes()


def write_dir(tmp_path, files):
    for name, content in files.items():
        (tmp_path / name).write_bytes(
            content.encode() if isinstance(content, str) else content
        )


def host_doc(rules, *, host="app.example.test", plugin="passthrough"):
    plugin_line = f"    plugin: {plugin}\n" if plugin is not None else ""
    body = (
        "version: 1\n"
        "hosts:\n"
        f"  {host}:\n"
        f"{plugin_line}"
        "    rules:\n" + textwrap.indent(rules.rstrip("\n"), "      ") + "\n"
    )
    return body


def sample_dir(tmp_path):
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "20-apps.yaml": APPS})
    return tmp_path


def test_projection(tmp_path):
    generation = tmp_path / "..2026_12_16"
    generation.mkdir()
    (tmp_path / "..data").symlink_to(generation)
    for file in SAMPLES.glob("*.yaml"):
        (generation / file.name).write_bytes(file.read_bytes())
        (tmp_path / file.name).symlink_to(Path("..data") / file.name)
    bundle, digest = read_bundle(tmp_path)
    assert set(bundle.hosts) == {
        "frigate.example.test",
        "shell.example.test",
        "tasks.example.test",
    }
    assert bundle.hosts["frigate.example.test"].plugin == "frigate_proxy"
    scrape = bundle.hosts["frigate.example.test"].rules[0]
    assert scrape.source_ip == ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    desktop = bundle.hosts["shell.example.test"].rules[0]
    assert desktop.source_ip == ["10.0.0.0/8", "192.168.0.0/16"]
    assert digest == read_bundle(SAMPLES)[1]


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "version: 1\nversion: 1",
        "version: 1\nunknown: true",
        "version: 1\ngroups: {household: [eve]}",
        "version: 1\ngroups: {g: [true]}",
        "version: 1\n---\nversion: 1",
        (SAMPLES / "20-apps.yaml").read_text(),
    ],
)
def test_no_partial_load(tmp_path, bad):
    sample_dir(tmp_path)
    (tmp_path / "99-extra.yml").write_text(bad)
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_empty_or_unresolved(tmp_path):
    with pytest.raises(ValueError):
        read_bundle(tmp_path)
    (tmp_path / "apps.yaml").write_bytes(APPS)
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_duplicate_host_key_in_one_file(tmp_path):
    sample_dir(tmp_path)
    (tmp_path / "30-dup.yaml").write_text(
        "version: 1\n"
        "hosts:\n"
        "  extra.example.test:\n"
        "    plugin: passthrough\n"
        "    rules:\n"
        "      - id: r\n"
        "        effect: permit\n"
        "        match: {uid: [alice]}\n"
        "  extra.example.test:\n"
        "    plugin: passthrough\n"
        "    rules: []\n"
    )
    with pytest.raises(ValueError, match="30-dup.yaml.*duplicate key.*line"):
        read_bundle(tmp_path)


def test_nested_duplicate_key(tmp_path):
    sample_dir(tmp_path)
    (tmp_path / "30-dup.yaml").write_text(
        "version: 1\n"
        "hosts:\n"
        "  extra.example.test:\n"
        "    plugin: passthrough\n"
        "    plugin: vikunja\n"
        "    rules:\n"
        "      - id: r\n"
        "        effect: permit\n"
        "        match: {uid: [alice]}\n"
    )
    with pytest.raises(ValueError, match="30-dup.yaml.*duplicate key.*line"):
        read_bundle(tmp_path)


def test_old_applications_shape_rejected(tmp_path):
    """The pre-hosts v1 shape (application IDs with a host field) is not
    accepted: version 1 was never released, so there is no fallback."""
    write_dir(
        tmp_path,
        {
            "apps.yaml": (
                "version: 1\n"
                "applications:\n"
                "  app:\n"
                "    host: app.example.test\n"
                "    plugin: passthrough\n"
                "    rules: []\n"
            )
        },
    )
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_old_response_field_rejected(tmp_path):
    """Version 1 was never released, so the old `response` key is rejected
    rather than aliased to `plugin`."""
    write_dir(
        tmp_path,
        {
            "apps.yaml": (
                "version: 1\n"
                "hosts:\n"
                "  app.example.test:\n"
                "    response: passthrough\n"
                "    rules: []\n"
            )
        },
    )
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_unknown_plugin_rejected(tmp_path):
    write_dir(tmp_path, {"apps.yaml": host_doc("[]", plugin="magic")})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_omitted_plugin_defaults_to_passthrough(tmp_path):
    write_dir(tmp_path, {"apps.yaml": host_doc("[]", plugin=None)})
    bundle, _ = read_bundle(tmp_path)
    assert bundle.hosts["app.example.test"].plugin == "passthrough"


@pytest.mark.parametrize(
    "rules",
    [
        "- id: r\n  effect: permit\n  path: ~\n  match: {uid: [alice]}",
        "- id: r\n  effect: permit\n  public: true\n  path: ~",
        "- id: r\n  effect: permit\n  public: true\n  path: null",
    ],
)
def test_explicit_null_path_rejected(tmp_path, rules):
    write_dir(tmp_path, {"apps.yaml": host_doc(rules)})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "rules",
    [
        "- id: r\n  effect: permit\n  match: {uid: [alice]}\n  source_ip: ~",
        "- id: r\n  effect: permit\n  public: true\n  path: /api/metrics\n  source_ip: null",
    ],
)
def test_explicit_null_source_ip_rejected(tmp_path, rules):
    write_dir(tmp_path, {"apps.yaml": host_doc(rules)})
    with pytest.raises(ValueError, match="source_ip must not be null"):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "rules",
    [
        "- id: r\n  effect: permit\n  public: true\n  path: /api/metrics\n  source_ip: []",
        "- id: r\n  effect: permit\n  match: {uid: [alice]}\n  source_ip: []",
        "- id: r\n  effect: forbid\n  source_ip: []",
    ],
)
def test_empty_source_ip_rejected(tmp_path, rules):
    write_dir(tmp_path, {"apps.yaml": host_doc(rules)})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "entry",
    [
        "10.0.0.1",
        "172.16.5.5",
        "192.168.1.20",
        "::1",
        "fd00::1234",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fd00::/8",
        "203.0.113.0/24",
    ],
)
def test_valid_source_ip_entries_load(tmp_path, entry):
    rules = f"- id: r\n  effect: forbid\n  source_ip: ['{entry}']"
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    bundle, _ = read_bundle(tmp_path)
    assert bundle.hosts["app.example.test"].rules[0].source_ip == [entry]


@pytest.mark.parametrize(
    "entry",
    [
        "10.0.0.1/8",  # host bits set
        "192.168.1.20/24",  # host bits set
        "fd00::1/8",  # host bits set (IPv6)
        "not-an-address",
        "10.0.0.0/33",
        "300.0.0.1",
        "10.0.0.0/-1",
        "",
    ],
)
def test_invalid_source_ip_entries_rejected(tmp_path, entry):
    rules = f"- id: r\n  effect: forbid\n  source_ip: ['{entry}']"
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    with pytest.raises(ValueError, match="invalid source_ip entry"):
        read_bundle(tmp_path)


def test_ip_only_forbid_without_match_is_accepted(tmp_path):
    rules = "- id: r\n  effect: forbid\n  source_ip: [10.0.0.0/8, fd00::/8]"
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    bundle, _ = read_bundle(tmp_path)
    rule = bundle.hosts["app.example.test"].rules[0]
    assert rule.effect == "forbid"
    assert rule.match == {}
    assert rule.source_ip == ["10.0.0.0/8", "fd00::/8"]


def test_ip_only_non_public_permit_rejected(tmp_path):
    rules = "- id: r\n  effect: permit\n  source_ip: [10.0.0.0/8]"
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    with pytest.raises(ValueError, match="authenticated permit requires selectors"):
        read_bundle(tmp_path)


def test_public_permit_with_source_ip_is_accepted(tmp_path):
    rules = "- id: r\n  effect: permit\n  public: true\n  path: /api/metrics\n  source_ip: [10.0.0.0/8]"
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    bundle, _ = read_bundle(tmp_path)
    rule = bundle.hosts["app.example.test"].rules[0]
    assert rule.public is True
    assert rule.source_ip == ["10.0.0.0/8"]


def test_authenticated_permit_with_match_and_source_ip(tmp_path):
    rules = (
        "- id: r\n  effect: permit\n  source_ip: [10.0.0.0/8, 192.168.0.0/16]\n"
        "  match: {uid: [alice], device: [desktop], organization: [homelab]}"
    )
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    bundle, _ = read_bundle(tmp_path)
    rule = bundle.hosts["app.example.test"].rules[0]
    assert rule.source_ip == ["10.0.0.0/8", "192.168.0.0/16"]
    assert rule.match == {
        "uid": ["alice"],
        "device": ["desktop"],
        "organization": ["homelab"],
    }


@pytest.mark.parametrize(
    "doc",
    [
        "version: 2",
        "version: '1'",
        "version: 1\ngroups:\n  Household: [alice]",
        "version: 1\ngroups:\n  9bad: [alice]",
        host_doc("- id: Bad\n  effect: permit\n  match: {uid: [alice]}"),
        host_doc("- id: -bad\n  effect: permit\n  match: {uid: [alice]}"),
        host_doc("[]", host="app.example.test:443"),
        host_doc("[]", host=".".join(["a" * 63] * 4)),
        host_doc("[]", host="APP.EXAMPLE.TEST"),
        host_doc("[]", host="app..example.test"),
        host_doc("[]", host="app.example.test."),
        host_doc("[]", host="-app.example.test"),
        host_doc("[]", host=""),
    ],
)
def test_invalid_names(tmp_path, doc):
    write_dir(tmp_path, {"apps.yaml": doc})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "doc",
    [
        "version: 1\ngroups:\n  base: &a [alice]\n  copy: *a",
        "version: 1\ngroups:\n  base: &b [alice]\n  extra:\n    <<: *b\n    more: [bob]",
        "version: 1\ngroups:\n  g: &c [alice]\nhosts:\n  a.example.test: *c",
    ],
)
def test_aliases_and_merges_rejected(tmp_path, doc):
    write_dir(tmp_path, {"apps.yaml": doc})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_errors_are_located_and_safe(tmp_path):
    sample_dir(tmp_path)
    secret = "leakme-982374"
    (tmp_path / "30-broken.yaml").write_text(f"version: 1\n{secret}: 1\n\tbad: 2\n")
    with pytest.raises(ValueError) as err:
        read_bundle(tmp_path)
    message = str(err.value)
    assert "30-broken.yaml" in message
    assert "line" in message
    assert secret not in message


def test_schema_errors_do_not_leak(tmp_path):
    write_dir(tmp_path, {"apps.yaml": "version: 1\ngroups: {g: {sekret-8421: 1}}"})
    with pytest.raises(ValueError) as err:
        read_bundle(tmp_path)
    message = str(err.value)
    assert "apps.yaml" in message
    assert "sekret-8421" not in message


@pytest.mark.parametrize(
    "extra",
    [
        # same host keys redefined in a second file
        APPS.decode(),
        # a second file reusing one host
        host_doc(
            "- id: r\n  effect: permit\n  match: {uid: [alice]}",
            host="frigate.example.test",
        ),
        # different host, same rule id
        host_doc(
            "- id: scrape\n  effect: permit\n  match: {uid: [alice]}",
            host="other.example.test",
        ),
        # same group name in two files
        "version: 1\ngroups:\n  household: [carol]",
    ],
)
def test_cross_file_conflicts(tmp_path, extra):
    sample_dir(tmp_path)
    (tmp_path / "30-extra.yaml").write_text(extra)
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_stray_visible_entry_rejected(tmp_path):
    sample_dir(tmp_path)
    (tmp_path / "99-notes.txt").write_text("hello")
    with pytest.raises(ValueError, match="99-notes.txt"):
        read_bundle(tmp_path)


def test_hidden_entries_ignored(tmp_path):
    sample_dir(tmp_path)
    (tmp_path / ".hidden.yaml").write_text("version: 1\nversion: 1\n")
    (tmp_path / ".hidden").write_text("garbage")
    bundle, _ = read_bundle(tmp_path)
    assert set(bundle.hosts) == {
        "frigate.example.test",
        "shell.example.test",
        "tasks.example.test",
    }


def test_empty_rules_close_host(tmp_path):
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc("[]")})
    bundle, _ = read_bundle(tmp_path)
    assert bundle.hosts["app.example.test"].rules == []


def test_public_federation_rejected(tmp_path):
    write_dir(
        tmp_path,
        {
            "10-groups.yaml": GROUPS,
            "apps.yaml": host_doc(
                "- id: r\n  effect: permit\n  public: true\n  path: /api/metrics",
                plugin="vikunja",
            ),
        },
    )
    with pytest.raises(ValueError, match="plugin requires a verified certificate"):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "rules",
    [
        "- id: r\n  effect: permit\n  match: {uid: [alice]}\n  path: api/metrics",
        "- id: r\n  effect: permit\n  match: {uid: [alice]}\n  path: /api/%2fmetrics",
        "- id: r\n  effect: permit",
        "- id: r\n  effect: permit\n  public: true",
        "- id: r\n  effect: permit\n  public: true\n  path: /\n  match: {}",
        "- id: r\n  effect: permit\n  public: true\n  path: /api/metrics\n  match: {uid: [alice]}",
        "- id: r\n  effect: forbid\n  public: true\n  path: /api/metrics",
        "- id: r\n  effect: permit\n  match: {device: [tablet]}",
        "- id: r\n  effect: permit\n  match: {unknown: [x]}",
        "- id: r\n  effect: permit\n  match: {uid: [' alice']}",
        "- id: r\n  effect: permit\n  match: {uid: ['alice bob']}",
        "- id: r\n  effect: permit\n  match: {uid: []}",
        "- id: r\n  effect: permit\n  match: {sha256: ['abc']}",
        "- id: r\n  effect: permit\n  match: {sha256: ['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA']}",
        "- id: r\n  effect: permit\n  match: {device: ['Tablet'], uid: [alice]}",
        "- id: r\n  effect: permit\n  match: {group: ['Bad Name']}",
        "- id: r\n  effect: permit\n  match: {common_name: ['bad/name']}",
        "- id: r\n  effect: forbid\n  source_ip: ['fe80::1%eth0']",
        "- id: r\n  effect: forbid\n  source_ip: ['fe80::%eth0/10']",
    ],
)
def test_rule_validation(tmp_path, rules):
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_valid_rules_load(tmp_path):
    rules = (
        "- id: exact\n  effect: permit\n  match: {uid: [alice]}\n  path: /api/metrics\n"
        "- id: spaces\n  effect: forbid\n  match: {common_name: [Trusted Client], organizational_unit: [team one]}\n"
        "- id: device-owner-group\n  effect: permit\n  match: {device: [tablet], group: [household]}\n"
    )
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": host_doc(rules)})
    bundle, _ = read_bundle(tmp_path)
    assert [r.id for r in bundle.hosts["app.example.test"].rules] == [
        "exact",
        "spaces",
        "device-owner-group",
    ]


def test_digest_depends_on_names_and_contents(tmp_path):
    one = tmp_path / "one"
    two = tmp_path / "two"
    one.mkdir()
    two.mkdir()
    write_dir(one, {"a.yaml": APPS, "g.yaml": GROUPS})
    write_dir(two, {"b.yaml": APPS, "g.yaml": GROUPS})
    assert read_bundle(one)[1] != read_bundle(two)[1]
    three = tmp_path / "three"
    three.mkdir()
    write_dir(three, {"a.yaml": APPS, "g.yaml": GROUPS})
    assert read_bundle(one)[1] == read_bundle(three)[1]
    (three / "g.yaml").write_bytes(GROUPS + b"\n")
    assert read_bundle(one)[1] != read_bundle(three)[1]
