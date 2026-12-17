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


def app_doc(rules, *, app="app", host="app.example.test", response="passthrough"):
    body = (
        "version: 1\n"
        "applications:\n"
        f"  {app}:\n"
        f"    host: {host}\n"
        f"    response: {response}\n"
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
    assert set(bundle.applications) == {"paseo", "frigate", "vikunja"}
    assert bundle.applications["frigate"].host == "frigate.example.test"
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


def test_nested_duplicate_key(tmp_path):
    sample_dir(tmp_path)
    (tmp_path / "30-dup.yaml").write_text(
        "version: 1\n"
        "applications:\n"
        "  extra:\n"
        "    host: extra.example.test\n"
        "    response: passthrough\n"
        "    host: other.example.test\n"
        "    rules:\n"
        "      - id: r\n"
        "        effect: permit\n"
        "        match: {uid: [alice]}\n"
    )
    with pytest.raises(ValueError, match="30-dup.yaml.*duplicate key.*line"):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "rules",
    [
        "- id: r\n  effect: permit\n  path: ~\n  match: {uid: [alice]}",
        "- id: r\n  effect: permit\n  public: true\n  path: ~",
        "- id: r\n  effect: permit\n  public: true\n  path: null",
    ],
)
def test_explicit_null_path_rejected(tmp_path, rules):
    write_dir(tmp_path, {"apps.yaml": app_doc(rules)})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


@pytest.mark.parametrize(
    "doc",
    [
        "version: 2",
        "version: '1'",
        "version: 1\ngroups:\n  Household: [alice]",
        "version: 1\ngroups:\n  9bad: [alice]",
        app_doc("- id: Bad\n  effect: permit\n  match: {uid: [alice]}", app="App"),
        app_doc("- id: -bad\n  effect: permit\n  match: {uid: [alice]}"),
        app_doc("[]", host="app.example.test:443"),
        app_doc("[]", host=".".join(["a" * 63] * 4)),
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
        "version: 1\ngroups:\n  g: &c [alice]\napplications:\n  a: *c",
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
        # same application redefined
        APPS.decode(),
        # different application, same host
        app_doc(
            "- id: r\n  effect: permit\n  match: {uid: [alice]}",
            app="twin",
            host="frigate.example.test",
        ),
        # different application, same rule id
        app_doc(
            "- id: scrape\n  effect: permit\n  match: {uid: [alice]}",
            app="other",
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
    assert set(bundle.applications) == {"paseo", "frigate", "vikunja"}


def test_empty_rules_close_application(tmp_path):
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": app_doc("[]")})
    bundle, _ = read_bundle(tmp_path)
    assert bundle.applications["app"].rules == []


def test_public_federation_rejected(tmp_path):
    write_dir(
        tmp_path,
        {
            "10-groups.yaml": GROUPS,
            "apps.yaml": app_doc(
                "- id: r\n  effect: permit\n  public: true\n  path: /api/metrics",
                response="vikunja",
            ),
        },
    )
    with pytest.raises(ValueError, match="federation"):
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
    ],
)
def test_rule_validation(tmp_path, rules):
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": app_doc(rules)})
    with pytest.raises(ValueError):
        read_bundle(tmp_path)


def test_valid_rules_load(tmp_path):
    rules = (
        "- id: exact\n  effect: permit\n  match: {uid: [alice]}\n  path: /api/metrics\n"
        "- id: spaces\n  effect: forbid\n  match: {common_name: [Trusted Client], organizational_unit: [team one]}\n"
        "- id: device-owner-group\n  effect: permit\n  match: {device: [tablet], group: [household]}\n"
    )
    write_dir(tmp_path, {"10-groups.yaml": GROUPS, "apps.yaml": app_doc(rules)})
    bundle, _ = read_bundle(tmp_path)
    assert [r.id for r in bundle.applications["app"].rules] == [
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
