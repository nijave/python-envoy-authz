# Cedar Application ACLs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to execute this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every access grant, including source-IP-restricted public endpoints and service-certificate scopes, reviewable in YAML and enforce it against the verified client certificate, downstream source IP, and policy host selected by hostname.

**Architecture:** Load a directory of strict YAML documents as one immutable Cedar policy set before gRPC starts serving. Look up the request hostname in the top-level `hosts` mapping, parse the optional downstream source IP, extract certificate facts, then run one Cedar decision. Only an allow reaches the configured built-in plugin hook, which can still refuse a request if federation fails. Roll out in three stages so Renovate and Mergify automatic digest promotion in `vmubtkube-a` stays on throughout: opt-in engine (`POLICY_DIR` unset by default) → GitOps activation with reviewed grants → post-migration cleanup removing the legacy gate.

**Tech Stack:** Python 3.12+ (image and CI 3.15), `uv` (`uv.lock`; `scripts/gen_protos.py` compiles the vendored Envoy protos), Pydantic 2, PyYAML, cryptography, `cedarpy==4.12.2`, pytest, Contour HTTPProxy, projected Kubernetes ConfigMaps, Argo CD, Renovate + Mergify.

---

## Scope and decisions

This plan uses synthetic test identities in examples. Those examples grant no household permissions. The real deployment lives in `~/Documents/workspace/infra/k8s-manifests/vmubtkube-a` (called `INFRA` below). This repository's `k8s.yaml` serves as an example. Run application commands from the root of `python-envoy-authz`.

1. An administrator writes structured YAML. The service owns the finite certificate field vocabulary, source-IP matching, Cedar schema and compiler. No raw Python, template evaluation, configurable X.509 OIDs, secrets, arbitrary headers or raw Cedar source appear in a rule. Changing access never requires reissuing a certificate.
2. A drop-in may define groups, hosts or both. One document owns each policy host and its complete list of rules. A shared group can span hosts. Duplicate keys, hosts, rule IDs and unknown references fail startup. This prevents losing an isolated deny file while keeping the same host's allow file. A missing host cannot grant access.
3. Each rule targets its enclosing policy host. Alternatives within a selector or `source_ip` list are OR; different selectors, `path`, and `source_ip` on the same rule are AND; matching permits are additive; any matching forbid wins. No match returns HTTP 403. A `device` selector requires a `uid` or `group` constraint to bind ownership. A `sha256` fingerprint identifies one issuance. UID and device grants survive renewal. A user grant covers new devices too. For device allowlists, omit the broader user grant.
4. `public: true` requires `effect: permit`, an exact raw HTTP `path`, and no `match` block; it accepts an optional `source_ip` list (recommended for internal-only endpoints such as Frigate `/api/metrics`, restricted to RFC1918 IPv4 CIDRs `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` to preserve PR #82). A query string, trailing slash or prefix match does not count. Reject a supplied invalid certificate even on public paths, a deliberate tightening. Do not enable public access on a federated host (`vikunja`).
5. `source_ip` accepts a nonempty list of IPv4 or IPv6 addresses or strict CIDRs (validated with `ipaddress.ip_network(..., strict=True)`). It works on public permits, authenticated permits, and forbids (including IP-only forbids without `match`). It compiles to Cedar `ipaddr` checks (`context has source_ip && (context.source_ip.isInRange(ip("...")) || ...)`). Missing or unparseable Envoy source addresses omit `source_ip` from context and fail closed on any rule requiring it.
6. **Backward-compatible opt-in rollout (Renovate + Mergify stays enabled):**
   - **Stage 1 (Tasks 1–5):** `Settings.policy_dir` defaults to `None`. When unset, the service logs that policy enforcement stays off and runs the existing certificate + RFC1918 Frigate metrics + Vikunja gate, so Renovate + Mergify auto-merging the new image digest into `vmubtkube-a` causes zero behavioral change. Once `POLICY_DIR` has any value (including empty/whitespace), Cedar mode runs strictly with no fallback and invalid/empty directories fail startup.
   - **Stage 2 (Tasks 6–7):** Once the Stage 1 image runs in production, merge `python-envoy-authz-policies.yaml` (with reviewed real grants, never closed `rules: []`) and wire `POLICY_DIR` + the projected volume in `vmubtkube-a/python-envoy-authz.yaml`.
   - **Stage 3 (Task 8):** After production verification and the rollback window, remove the legacy non-policy gate and make `POLICY_DIR` mandatory (defaulting to `/etc/envoy-authz/policy.d`).
7. Preserve every 2026-12-20 security hardening change across both modes and all plugins: fail-closed CRL (`configure_crl`, PR #81), RFC1918 restriction on Frigate `/api/metrics` (PR #82), header overwrite `append_action=OVERWRITE_IF_EXISTS_OR_ADD` with `append` unset (PR #80), `_sanitize_path` query stripping + 256-char length truncation for logs and spans (PR #84), `Cache-Control: no-store` on `/oauth/authorize` redirects and token/error JSON responses (PR #89), `uv` with vendored Envoy protos compiled by `scripts/gen_protos.py` (PRs #90, #93, #103), and the hardened non-root `--no-build` `Dockerfile` + `.dockerignore` (PRs #85, #86, #92, #93).
8. Require a complete startup snapshot when Cedar runs. Use versioned immutable ConfigMaps and a Deployment rollout. No watcher, Kubernetes API client, request-time filesystem I/O or dependence on Reloader discovering projected volumes. All policy writers control access and must have the same review permissions as the authz deployment.

### What replaces the existing branches

| Current behavior in `envoy_authz/grpc_service.py` | Cedar-mode replacement (Stage 1 opt-in; sole path after Stage 3) | Proof |
|---|---|---|
| Lines 226–240 grant on RFC1918 IPv4 Frigate `/api/metrics` or any verified cert | Exact `path` + RFC1918 `source_ip` becomes an explicit public rule. Verification supplies facts only. | Delete or move `scrape` in YAML, or send a public/IPv6/missing IP, and repeat the request. |
| Lines 270–284 inject `X-Proxy-Secret` by hostname (`OVERWRITE_IF_EXISTS_OR_ADD`) | A Cedar allow selects the host's `frigate_proxy` plugin (keeping `OVERWRITE_IF_EXISTS_OR_ADD` and unset `append`). Startup binding limits where the secret can go. | A policy denial returns 403 before header construction. |
| Lines 285–420 select federation using the host and otherwise pass through (`OVERWRITE_IF_EXISTS_OR_ADD`, `Cache-Control: no-store`) | Explicit `vikunja` and `passthrough` plugins. Omitting `plugin` defaults to `passthrough`. Provider hosts only check the credential destination at startup. | A denied device cannot reuse an already cached bearer; allowed calls keep `no-store` and header overwrite. |
| Procedural allow branches could bypass denial | Keep the only Cedar success response builder downstream of the decision and dispatch through one post-permit plugin hook; delete the legacy gate in Stage 3. | Review the focused tests and inspect all plugin `handle` calls in Tasks 4 and 8. |

### Example files under `/etc/envoy-authz/policy.d`

`10-groups.yaml`

```yaml
version: 1
groups:
  household: [alice, bob]
```

`20-apps.yaml`

```yaml
version: 1
hosts:
  frigate.example.test:
    plugin: frigate_proxy
    rules:
      - id: scrape
        effect: permit
        public: true
        path: /api/metrics
        source_ip:
          - 10.0.0.0/8
          - 172.16.0.0/12
          - 192.168.0.0/16
      - id: household-cameras
        effect: permit
        match: {group: [household]}
      - id: shared-tablet
        effect: forbid
        match: {uid: [alice], device: [tablet]}
  shell.example.test:
    rules:
      - id: managed-desktop
        effect: permit
        source_ip: [10.0.0.0/8, 192.168.0.0/16]
        match: {uid: [alice], device: [desktop], organization: [homelab]}
  tasks.example.test:
    plugin: vikunja
    rules:
      - id: tasks
        effect: permit
        match: {group: [household]}
      - id: exclude-one-issuance
        effect: forbid
        match:
          sha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
```

Removing `scrape` must close anonymous access with no Python change. Moving it to a different test host must open only that exact path and IP range there. Changing `plugin` alone must never grant access.

## File map and migration boundary

| File | Responsibility |
|---|---|
| `envoy_authz/policy_facts.py` | Strict certificate projection separate from best-effort `identity.py` logging |
| `envoy_authz/policy_files.py` | Typed YAML (including `source_ip` CIDR checks), duplicate detection, whole-directory checks and digest |
| `envoy_authz/policy.py` | Cedar compilation (with `ipaddr`), schema check, one decision and a local preflight CLI |
| `envoy_authz/plugins/{__init__,api,builtins,vikunja}.py`, `envoy_authz/responses.py` | Post-permit plugin registry and handlers keeping header overwrite and `Cache-Control: no-store` |
| `envoy_authz/config.py`, `envoy_authz/grpc_service.py`, `envoy_authz/__main__.py` | Opt-in `POLICY_DIR` settings (Stage 1), startup wiring, plugin dispatch, `_sanitize_path` telemetry; legacy gate removed in Stage 3 |
| `tests/unit/test_policy_{facts,files}.py`, `tests/unit/test_policy.py`, `tests/unit/test_policy_check.py` | Independent behavioral tests (including `source_ip`, opt-in legacy mode, and plugin regressions) |
| `tests/conftest.py`, existing Check/span/integration tests, `tests/fixtures/policy.d/` | Run current workflows in both legacy (Stage 1) and explicit-policy modes |
| `README.md`, `docs/federation.md`, `docker-compose.vikunja.yml`, `k8s.yaml`, `.dockerignore` | Operator contract, runnable examples with `POLICY_DIR` set, and hardened image context |
| `scripts/check_policy_mount.py`, `tests/unit/test_policy_mount.py` | Cross-repo preflight checking projected policy, HTTPProxy hosts, `crlSecret`, `HA_CRL`, and credential bindings |
| `$INFRA/python-envoy-authz.yaml`, `$INFRA/python-envoy-authz-policies.yaml` | Reviewed per-host grants (including `sleep-worker` and `blackbox-exporter`) and Stage 2 activation |

Because Renovate and Mergify auto-merge digest bumps for `python-envoy-authz` into `vmubtkube-a`, Stage 1 keeps `POLICY_DIR` unset by default so the new image deploys harmlessly before Stage 2 enables enforcement.

---

### Task 1: Extract authenticated policy facts

**Files:** Create `envoy_authz/policy_facts.py` and `tests/unit/test_policy_facts.py`. Read `$INFRA/homelab-pki/tofu/{locals,devices}.tf` and `tests/conftest.py:_build_signed_cert`.

- [ ] **Step 1: Write the identity contract tests.** Use real generated leaves. The PKI sets UID to the person or service (`nick`, `kara`, `sleep-worker`, `blackbox-exporter`), one DNS SAN to the device FQDN, and CN to the same FQDN by default. Service certificates omit `surname`, `given_name`, and `email` and must still extract cleanly. Use the SAN for device identity even if a future CN override changes the display name.

```python
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from envoy_authz.policy_facts import certificate_facts

DOMAIN = "ha.apps.somemissing.info"

def test_same_person_distinct_devices(trusted_client_cert_pem, trusted_client_cert_other_device_pem):
    first, second = [
        x509.load_pem_x509_certificate(p.encode())
        for p in (trusted_client_cert_pem, trusted_client_cert_other_device_pem)
    ]
    a, b = [certificate_facts(c, DOMAIN) for c in (first, second)]
    assert a["uid"] == b["uid"] == ["nick"]
    assert a["device"] == ["trusted-client"]
    assert b["device"] == ["nick-ipad"]
    assert a["sha256"] == [first.fingerprint(hashes.SHA256()).hex()]
    assert a["sha256"] != b["sha256"]
    assert a["organizational_unit"] == []

def test_missing_uid_or_wrong_domain_fails(no_uid_client_cert_pem, trusted_client_cert_pem):
    for pem, domain in [(no_uid_client_cert_pem, DOMAIN), (trusted_client_cert_pem, "example.org")]:
        with pytest.raises(ValueError):
            certificate_facts(x509.load_pem_x509_certificate(pem.encode()), domain)
```

- [ ] **Step 2: Run** `uv run pytest tests/unit/test_policy_facts.py -v`. Expect missing module.
- [ ] **Step 3: Project a fixed set of facts.** Call only after `verify_client_cert` succeeds. Reject ambiguous scalar attributes. Keep the UID identical to federation's subject. Preserve case for subject strings, normalize DNS case and require one device label. No fallback to HTTP headers or Envoy principal.

```python
import re
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
UID = re.compile(r"[A-Za-z0-9._-]{1,256}")
FIELDS = ("uid", "device", "common_name", "organization", "organizational_unit", "sha256", "group")

def certificate_facts(cert, domain):
    def values(oid, *, many=False):
        items = [a.value for a in cert.subject.get_attributes_for_oid(oid)]
        if (not many and len(items) > 1) or any(
            not isinstance(x, str) or not x or x != x.strip() for x in items
        ):
            raise ValueError("invalid or ambiguous subject")
        return items

    uid = values(NameOID.USER_ID)
    if not uid or not UID.fullmatch(uid[0]):
        raise ValueError("invalid uid")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("missing SAN") from exc
    names = san.get_values_for_type(x509.DNSName)
    if len(names) != 1:
        raise ValueError("expected one device DNS SAN")
    device, _, suffix = names[0].lower().partition(".")
    if not LABEL.fullmatch(device) or not suffix or suffix != domain.lower():
        raise ValueError("unexpected device DNS SAN")
    return {
        "uid": uid, "device": [device],
        "common_name": values(NameOID.COMMON_NAME),
        "organization": values(NameOID.ORGANIZATION_NAME),
        "organizational_unit": values(NameOID.ORGANIZATIONAL_UNIT_NAME, many=True),
        "sha256": [cert.fingerprint(hashes.SHA256()).hex()],
    }
```

- [ ] **Step 4: Run** `uv run pytest tests/unit/test_policy_facts.py tests/unit/test_subject.py -v`. Expect both suites green. Keep email, name and display fields out of the authorization vocabulary.
- [ ] **Step 5: Commit** `git add envoy_authz/policy_facts.py tests/unit/test_policy_facts.py && git commit -m "feat: derive policy facts from verified client certificates"`.

---

### Task 2: Load a complete YAML directory (including `source_ip`)

**Files:** Create `envoy_authz/policy_files.py` and `tests/unit/test_policy_files.py`. Put the two example YAML blocks verbatim into `tests/fixtures/policy.d/10-groups.yaml` and `tests/fixtures/policy.d/20-apps.yaml`.

- [ ] **Step 1: Exercise projected symlinks, malformed documents, duplicate keys, cross-file conflicts, and `source_ip` checks.** Cover valid IPv4/IPv6 addresses and strict CIDRs, rejected host-bits-set CIDRs (e.g. `10.0.0.1/8`), empty/null `source_ip`, public permits with `source_ip`, IP-only `forbid` without `match`, and IP-only `permit` without `public: true` (must fail).

```python
from pathlib import Path
import pytest
from envoy_authz.policy_files import read_bundle

SAMPLES = Path(__file__).parents[1] / "fixtures/policy.d"

def test_projection(tmp_path):
    generation = tmp_path / "..2026_12_16"
    generation.mkdir()
    (tmp_path / "..data").symlink_to(generation)
    for file in SAMPLES.glob("*.yaml"):
        (generation / file.name).write_bytes(file.read_bytes())
        (tmp_path / file.name).symlink_to(Path("..data") / file.name)
    bundle, digest = read_bundle(tmp_path)
    assert set(bundle.hosts) == {"shell.example.test", "frigate.example.test", "tasks.example.test"}
    assert digest == read_bundle(SAMPLES)[1]

@pytest.mark.parametrize("bad", [
    "", "version: 1\nversion: 1", "version: 1\nunknown: true",
    "version: 1\ngroups: {household: [eve]}",
    "version: 1\ngroups: {g: [true]}", "version: 1\n---\nversion: 1",
    (SAMPLES / "20-apps.yaml").read_text(),
    "version: 1\nhosts:\n  a.test:\n    rules:\n      - {id: r1, effect: permit, source_ip: [10.0.0.0/8]}",
    "version: 1\nhosts:\n  a.test:\n    rules:\n      - {id: r1, effect: forbid, source_ip: [10.0.0.1/8]}",
    "version: 1\nhosts:\n  a.test:\n    rules:\n      - {id: r1, effect: forbid, source_ip: []}",
])
def test_no_partial_load(tmp_path, bad):
    for file in SAMPLES.glob("*.yaml"):
        (tmp_path / file.name).write_bytes(file.read_bytes())
    (tmp_path / "99-extra.yml").write_text(bad)
    with pytest.raises(ValueError):
        read_bundle(tmp_path)
```

- [ ] **Step 2: Run** `uv run pytest tests/unit/test_policy_files.py`. Expect missing loader.
- [ ] **Step 3: Define the v1 grammar.** Restrict policy literals to simple printable tokens and strict `ipaddress.ip_network(..., strict=True)` values so the compiler never receives raw Cedar syntax. Reject empty selectors, duplicate IDs, unknown fields, unowned device rules, null `path`/`source_ip`, and unresolved groups. A missing optional O or OU produces an empty set and matches neither permit nor forbid selectors. If an attribute must appear for access, require it in the permit itself.

```python
import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Annotated, Literal
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .plugins import PLUGINS
from .policy_facts import FIELDS, LABEL, UID

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")]
Values = Annotated[list[str], Field(min_length=1)]

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

class Rule(Strict):
    id: Name
    effect: Literal["permit", "forbid"]
    public: bool = False
    path: str | None = None
    source_ip: Values | None = None
    match: dict[str, Values] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check(self):
        if "path" in self.model_fields_set and self.path is None:
            raise ValueError("path must not be null")
        if "source_ip" in self.model_fields_set and self.source_ip is None:
            raise ValueError("source_ip must not be null")
        if self.public:
            if not self.path or "match" in self.model_fields_set or self.effect != "permit":
                raise ValueError("public requires an exact path and no selectors")
        elif self.effect == "permit":
            if not self.match:
                raise ValueError("authenticated permit requires selectors")
        elif not self.match and not self.source_ip:
            raise ValueError("forbid requires selectors or source_ip")
        if self.path is not None and not re.fullmatch(r"/[A-Za-z0-9._/-]*", self.path):
            raise ValueError("invalid raw path")
        if self.source_ip is not None:
            for entry in self.source_ip:
                try:
                    ipaddress.ip_network(entry, strict=True)
                except ValueError as exc:
                    raise ValueError("invalid source_ip entry") from exc
        if "device" in self.match and not {"uid", "group"}.intersection(self.match):
            raise ValueError("device requires owner")
        for key, items in self.match.items():
            if key not in FIELDS:
                raise ValueError("unknown selector")
            for value in items:
                if not re.fullmatch(r"[A-Za-z0-9._ -]{1,256}", value) or value != value.strip():
                    raise ValueError("invalid selector value")
                if key == "sha256" and not re.fullmatch("[0-9a-f]{64}", value):
                    raise ValueError("invalid SHA-256")
                if key == "device" and not LABEL.fullmatch(value):
                    raise ValueError("invalid device")
                if key == "uid" and not UID.fullmatch(value):
                    raise ValueError("invalid uid")
        return self

class Host(Strict):
    plugin: str = "passthrough"
    rules: list[Rule]

    @model_validator(mode="after")
    def validate_plugin(self):
        plugin = PLUGINS.get(self.plugin)
        if plugin is None:
            raise ValueError("unknown plugin")
        if plugin.requires_certificate and any(rule.public for rule in self.rules):
            raise ValueError("plugin requires a verified certificate")
        return self

class Document(Strict):
    version: int = Field(ge=1, le=1)
    groups: dict[Name, Values] = Field(default_factory=dict)
    hosts: dict[str, Host] = Field(default_factory=dict)
```

- [ ] **Step 4: Add whole-directory loading.** Use a local `SafeLoader` subclass that forbids aliases, merges, non-string keys, and duplicate keys. Resolve the projected `..data` generation once, ignore hidden entries, and reject stray visible files. Never catch a read failure and proceed with fewer rules.
- [ ] **Step 5: Run** `uv run pytest tests/unit/test_policy_files.py -v`. Expect all cases green. Explicit `rules: []` closes a host. A missing `rules` key fails.
- [ ] **Step 6: Commit** `git add envoy_authz/policy_files.py tests/unit/test_policy_files.py tests/fixtures/policy.d/10-groups.yaml tests/fixtures/policy.d/20-apps.yaml && git commit -m "feat: validate policy drop-ins as one configuration"`.

---

### Task 3: Compile and run a single Cedar policy set (with Cedar `ipaddr`)

**Files:** Edit `pyproject.toml`, `uv.lock`. Create `envoy_authz/policy.py` and `tests/unit/test_policy.py`.

- [ ] **Step 1: Add the dependency with `uv` and verify lock sources and runtime wheels.** Run `uv add 'cedarpy==4.12.2'`, `uv run --no-sync python -I scripts/gen_protos.py`, and `uv run python -c 'from cedarpy import PolicySet, is_authorized, validate_policies'`. Inspect `uv.lock` for unrelated changes. Verify `cedarpy==4.12.2` provides a prebuilt wheel for the deployed Python 3.15 image architecture (`cp315-manylinux_2_17_x86_64` exists; no `cp315` `aarch64` wheel ships yet, so `--no-build` in the hardened `Dockerfile` requires `linux/amd64`).
- [ ] **Step 2: Specify the behavior.** Use [tests/fixtures/policy.d/](../../../tests/fixtures/policy.d/) and synthetic certificate facts in `tests/unit/test_policy.py`. Verify:
  - UID, device, group, organization, and fingerprint matches, plus both rule orders for a matching forbid.
  - Exact raw metrics path with RFC1918 IPv4 (`10.0.0.1`, `172.16.5.5`, `192.168.1.20`) allows, while public IPv4 (`203.0.113.7`), out-of-range (`172.32.0.1`), IPv6 (`::1`, `fd00::1234`), IPv4-mapped IPv6 (`::ffff:10.0.0.1`), malformed (`not-an-address`), and missing (`None` / `""`) source addresses deny.
  - IPv6 address/CIDR rules match IPv6 sources and reject IPv4 sources.
  - Authenticated rules with `source_ip` require both a verified cert match and a matching source IP.
  - IP-only `forbid` rules block both anonymous and authenticated requests from matching source IPs.
  - Moving the public rule between policy hosts alters access with no Python changes.
- [ ] **Step 3: Test hostname selection.** Run `uv run pytest tests/unit/test_policy.py`. `Engine.decide(host, path, facts, source_address=None)` takes the authority, raw path, verified facts, and optional source IP string. Expect missing hosts, unknown hosts, malformed authorities, leading-zero ports, and ports outside 1–65535 to deny. Check that mixed case and valid ports select the same host. Duplicate policy hosts must fail startup.
- [ ] **Step 4: Compile and index once.** In `envoy_authz/policy.py`, declare optional `source_ip?: ipaddr` in `SCHEMA`:

```python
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
```

In `_compile_rule(host, rule)`:
- Add `context.verified` whenever `rule.match` is nonempty (covers authenticated permits and authenticated forbids; omits it for `public: true` permits and IP-only forbids).
- Add `context.path == <json literal>` when `rule.path is not None`.
- Add `context has source_ip && (` + `" || ".join(f"context.source_ip.isInRange(ip({json.dumps(str(ipaddress.ip_network(cidr, strict=True)))}))" for cidr in rule.source_ip)` + `)` when `rule.source_ip is not None` (using `||` rather than variadic `isInRange(a, b)` for Cedar 4.12.2 compatibility).
- Add `context.<field>.containsAny(<json list>)` for each selector in `sorted(rule.match.items())`.

In `Engine.decide(host, path, facts, source_address=None)`:
- Parse nonempty `source_address` strings with `ipaddress.ip_address`. If valid, set `context["source_ip"] = {"__extn": {"fn": "ip", "arg": str(parsed)}}`. If absent or unparseable, omit `source_ip` from `context`.
- Check generated policies against `SCHEMA` with `validate_policies` before serving.
- [ ] **Step 5: Verify the error path.** Exercise Cedar exceptions and a result with both an allow and diagnostic errors. Both must deny. Verify unmatched requests, unknown hosts, and empty rule sets cannot select a plugin.
- [ ] **Step 6: Run** `uv run pytest tests/unit/test_policy*.py -v` and `uv run python -m envoy_authz.policy tests/fixtures/policy.d`. Expect green and a SHA-256 digest followed by `frigate.example.test shell.example.test tasks.example.test`, without CA material, a server, or provider secrets.
- [ ] **Step 7: Commit** `git add pyproject.toml uv.lock envoy_authz/policy.py tests/unit/test_policy.py && git commit -m "feat: compile host ACLs into a single Cedar decision"`.

---

### Task 4: Wire opt-in Cedar enforcement and post-permit plugins (Stage 1)

**Files:** Create `envoy_authz/plugins/{__init__,api,builtins,vikunja}.py`, `envoy_authz/responses.py`, `tests/unit/test_policy_check.py`. Edit `envoy_authz/config.py`, `envoy_authz/grpc_service.py`, `envoy_authz/__main__.py`, `envoy_authz/federator/providers.py`, `envoy_authz/providers.yaml`, `tests/conftest.py`, `tests/unit/test_check.py`, `tests/unit/test_grpc_span.py`, `tests/unit/test_main.py`, `tests/integration/test_check.py`. Keep `envoy_authz/federator/` protocol implementations and fail-closed `configure_crl` intact.

- [ ] **Step 1: Build a test-only deployment policy fixture.** In `tests/conftest.py`, add `service_policy` with RFC1918 `source_ip` on `frigate.apps.somemissing.info`'s `scrape` rule so Cedar-mode tests mirror PR #82:

```python
TEST_HOSTS = {
    "vikunja.example.com": "vikunja",
    "frigate.apps.somemissing.info": "frigate_proxy",
    "other.example.com": "passthrough",
    "home.apps.somemissing.info": "passthrough",
    "home-assistant.apps.somemissing.info": "passthrough",
    "example.somemissing.info": "passthrough",
}
RFC1918_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

@pytest.fixture(scope="session")
def service_policy(tmp_path_factory):
    root = tmp_path_factory.mktemp("service-policy")
    hosts = {}
    for host, plugin in TEST_HOSTS.items():
        if plugin == "vikunja":
            continue
        rules = [{"id": host.partition(".")[0], "effect": "permit", "match": {"uid": ["nick", "email-client", "mixed-case"]}}]
        if plugin == "frigate_proxy":
            rules.append({
                "id": "scrape",
                "effect": "permit",
                "public": True,
                "path": "/api/metrics",
                "source_ip": RFC1918_CIDRS,
            })
        hosts[host] = {"plugin": plugin, "rules": rules}
    (root / "service.yaml").write_text(yaml.safe_dump({"version": 1, "hosts": hosts}))
    return root
```

- [ ] **Step 2: Write end-to-end gate and Stage 1 opt-in regressions in `tests/unit/test_policy_check.py`.**
  - **Stage 1 opt-in safety:** With `POLICY_DIR=None`, `AuthorizationService` starts cleanly without a policy directory, logs that policy enforcement stays off, and preserves the legacy certificate + RFC1918 `/api/metrics` + Vikunja gate. With `POLICY_DIR=""` or `POLICY_DIR="   "` or a broken directory, startup raises `ValueError` (never falls back to legacy mode).
  - **Cedar enforcement (`POLICY_DIR` set):**
    - Known hostname works without context extensions; conflicting context/headers select the same plugin; unknown host denies.
    - Frigate `/api/metrics` without a cert allows RFC1918 IPv4 (injecting `X-Proxy-Secret` with `append_action=OVERWRITE_IF_EXISTS_OR_ADD` and `append` unset) and denies public IPv4, IPv6, malformed, and missing source addresses. Removing `scrape` closes metrics.
    - Service certificates (`sleep-worker`, `blackbox-exporter`) succeed only on their permitted host and deny on all other hosts.
    - A forbidden device fails with 403 before federation even with a cached bearer (assert the federation handler does not run).
    - Allowed Vikunja calls keep `append_action=OVERWRITE_IF_EXISTS_OR_ADD` (with `append` unset) on `Authorization` and `Cache-Control: no-store` on `/oauth/authorize` redirects and token/error JSON responses.
    - Logged paths and `authz.path` spans strip query strings and cap length at 256 characters (`_sanitize_path`).
- [ ] **Step 3: Run** `uv run pytest tests/unit/test_policy_check.py -x`. Expect failures before implementation.
- [ ] **Step 4: Wire opt-in startup before readiness.** Add these `Settings` fields in `envoy_authz/config.py`:

```python
policy_dir: str | None = None
device_domain: str = "ha.apps.somemissing.info"
frigate_proxy_host: str | None = None
```

In `AuthorizationService.__init__`:
- When `config.settings.policy_dir is None`: set `self._policy = None`, `self._plugins = {}`, and log `INFO` that Cedar policy enforcement stays off (`POLICY_DIR` unset; legacy certificate gate active).
- When `config.settings.policy_dir is not None`: reject empty/whitespace string with `ValueError("empty policy directory")`, load `Engine(Path(config.settings.policy_dir))`, instantiate each referenced plugin from `PLUGINS`, call `plugin.validate_binding(host, config)`, and log `"Loaded policy digest=%s hosts=%s"`.
- Keep construction inside `register_services` after provider initialization and before `server.start()`. Keep `configure_crl` fail-closed behavior untouched.

- [ ] **Step 5: Wire `AuthorizationService.Check` for both modes and keep `_sanitize_path`.**
  - Keep `_sanitize_path()` (query stripping + 256-char length truncation) for both the `Request received` INFO log and the `authz.path` span attribute in both modes.
  - When `self._policy is not None`:
    - Verify any supplied leaf; a verification or `certificate_facts` failure denies even on public paths.
    - Pass `http.host`, raw `path`, `facts` (or `None` when no cert), and `request.attributes.source.address.socket_address.address` into `self._policy.decide(...)`.
    - Record `authz.allowed`, `authz.host` (normalized hostname), `authz.path` (`_sanitize_path(path)`), and `authz.public_access` on the span.
    - Deny (`forbidden()`) without invoking any plugin on `plugin_name is None`.
    - On allow, dispatch `self._plugins[plugin_name].handle(RequestContext(...))` inside a fail-closed `try/except`.
  - When `self._policy is None` (Stage 1 legacy mode):
    - Delegate to a cleanly isolated `_check_legacy(...)` helper preserving the existing `main` behavior (RFC1918 `/api/metrics` + verified cert + Frigate secret injection + Vikunja federation via `envoy_authz.plugins.vikunja`) so Stage 3 can delete `_check_legacy` in one clean sweep.

- [ ] **Step 6: Add built-in plugins keeping PR #80 and PR #89 security fixes.**
  - `envoy_authz/plugins/builtins.py`:
    - `PassthroughPlugin`: returns `ok([])`.
    - `FrigateProxyPlugin`: validates `host == config.settings.frigate_proxy_host`; returns `X-Proxy-Secret` with `append_action=HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD` and `append` unset (PR #80).
  - `envoy_authz/plugins/vikunja.py`:
    - Move `_vikunja`, `_SESSIONS`, `init_federator`, `teardown_federator`, and the Vikunja dispatch/OAuth/bootstrap logic here.
    - Keep `append_action=HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD` (with `append` unset) on injected `Authorization` (PR #80).
    - Keep `Cache-Control: no-store` on both `_app_authorize` (302 redirect carrying live auth code) and `_json_response` (token responses and OAuth errors, PR #89).
    - Keep `validate_binding` requiring federation initialized and `provider_for_host(host) is provider`, and `requires_certificate = True`.

- [ ] **Step 7: Update existing tests cleanly.**
  - Keep every PR #80, #81, #82, #84, #89 test passing.
  - Ensure `tests/unit/test_check.py`, `tests/unit/test_grpc_span.py`, and `tests/integration/test_check.py` exercise Cedar mode (via `service_policy` + `policy_dir`) AND keep focused legacy-mode coverage in `tests/unit/test_policy_check.py` for Stage 1.
  - Specifically check that `test_check_log_and_span_paths_do_not_leak_query_secrets`, `test_check_span_path_is_sanitized_and_truncated`, `test_check_federated_bearer_overwrites_client_authorization_header`, `test_check_frigate_x_proxy_secret_overwrites_existing_header`, `test_check_app_authorize_redirect_and_oauth_errors_are_not_cacheable`, and all RFC1918 tests in `tests/integration/test_check.py` pass under Cedar mode.

- [ ] **Step 8: Run** `uv run pytest tests/unit/test_policy_check.py tests/unit/test_check.py tests/unit/test_grpc_span.py tests/integration/test_check.py -v`. Expect all green.
- [ ] **Step 9: Commit** `git add envoy_authz/ tests/ && git commit -m "feat: add opt-in Cedar authorization and post-permit plugins"` (staging explicit paths).

---

### Task 5: Update examples, hardened container context, and local federation

**Files:** Edit `README.md`, `docs/federation.md`, `docker-compose.vikunja.yml`, `tests/integration/test_integration_vikunja.py`, `k8s.yaml`, `.dockerignore`. Create `examples/policy.d/tasks.yaml`. Keep `Dockerfile`'s hardened `uv --no-build` + non-root `USER app` + pinned digests intact.

- [ ] **Step 1: Add a contract test to `tests/unit/test_policy.py`.** Run `uv run pytest tests/unit/test_policy.py -k compose` and expect the missing examples directory. Verify `examples/policy.d` permits the sample UID at `vikunja.local` and denies anonymous access.
- [ ] **Step 2: Write `examples/policy.d/tasks.yaml` and wire Compose.** Set `POLICY_DIR=/etc/envoy-authz/policy.d` in `docker-compose.vikunja.yml` and mount `- ./examples/policy.d:/etc/envoy-authz/policy.d:ro` on the federator service.
- [ ] **Step 3: Update example `k8s.yaml`.** Add the `example-acl` ConfigMap, set `POLICY_DIR=/etc/envoy-authz/policy.d`, and mount `/etc/envoy-authz/policy.d` read-only. Never package sample grants into the image.
- [ ] **Step 4: Keep `.dockerignore` and `Dockerfile` hardened.** Keep all PR #86 exclusions in `.dockerignore` (`.env`, `.env.*`, `.superpowers/`, `.claude/`, `.coverage`, `*.pem`, `scripts/`, `tests/`, `docs/`) and add `examples/` and `tls/` so `COPY . /app` never bakes sample policies or local keys into the image. Keep `Dockerfile`'s digest-pinned base/`grpc_health_probe`, `uv sync --locked --no-dev --no-build`, `chmod -R go-w /opt/venv`, and `USER app` (UID 1000).
- [ ] **Step 5: Document the startup contract in `README.md` and `docs/federation.md`.** Document `POLICY_DIR` (opt-in during Stage 1, default `/etc/envoy-authz/policy.d` after Stage 3), `DEVICE_DOMAIN`, `FRIGATE_PROXY_HOST`, `source_ip`, and the `uv run python -m envoy_authz.policy` digest command.
- [ ] **Step 6: Verify lint, lock sources, tests, Compose, and non-root read-only container image.**

```bash
uv run ruff check .
uv run --no-sync python -I scripts/gen_protos.py
uv run pytest
docker compose -f docker-compose.vikunja.yml config --quiet
docker build -t python-envoy-authz:policy-check .
docker run --rm --read-only --entrypoint python3 python-envoy-authz:policy-check -c 'import cedarpy'
```

Expect all green, with the live Vikunja test skipped unless `RUN_INTEGRATION=1`.
- [ ] **Step 7: Commit** explicit paths (`README.md`, `docs/federation.md`, `docker-compose.vikunja.yml`, `tests/integration/test_integration_vikunja.py`, `k8s.yaml`, `.dockerignore`, `examples/policy.d/tasks.yaml`, `tests/unit/test_policy.py`).

---

### Task 6: Check existing Contour hosts and prepare the reviewed projected policy in `vmubtkube-a`

**Files:** Create `scripts/check_policy_mount.py` and `tests/unit/test_policy_mount.py` in `python-envoy-authz`. In `$INFRA`, update `python-envoy-authz.yaml` and create `python-envoy-authz-policies.yaml`. Leave the eight HTTPProxies unchanged. Do not place bare policy YAML in Argo source directories; use YAML strings inside immutable ConfigMaps in `projectcontour`.

| HTTPProxy source | host | plugin |
|---|---|---|
| `proxy_homeassistant.yaml` | `ha.apps.somemissing.info` | `passthrough` |
| `proxy_frigate_apps_somemissing_info.yaml` | `frigate.apps.somemissing.info` | `frigate_proxy` |
| `proxy_vikunja_apps_somemissing_info.yaml` | `vikunja.apps.somemissing.info` | `vikunja` |
| `proxy_paseo_apps_somemissing_info.yaml` | `paseo.apps.somemissing.info` | `passthrough` |
| `papra/proxy.yaml` | `papra.apps.somemissing.info` | `passthrough` |
| `snappymail.yaml` | `mail.apps.somemissing.info` | `passthrough` |
| `selfoss.yaml` | `rss.nickv.me` | `passthrough` |
| `sleep-analyzer/proxy.sleep-analyzer.yaml` | `sleep.apps.somemissing.info` | `passthrough` |

- [ ] **Step 1: Add the cross-repository preflight.** In `scripts/check_policy_mount.py`, reconstruct the required read-only projection from the Deployment and immutable ConfigMaps. Reject unsafe paths, duplicate projected filenames, optional sources, missing or unmounted keys, missing `POLICY_DIR`, or non-projected volumes. Load the reconstructed directory with `Engine`. Compare its hostnames to all HTTPProxies referencing `projectcontour/python-envoy-authz`, including nested manifests (`papra/proxy.yaml`). Reject missing/extra hosts, disabled virtual host or route authorization, `failOpen: true`, missing `clientValidation.caSecret` or `clientValidation.crlSecret`, `skipClientCertValidation: true`, missing `HA_CRL` on the Deployment, and mismatched `FRIGATE_PROXY_HOST` / `VIKUNJA_HOST` bindings. Print the digest and sorted hostnames.

```bash
uv run ruff check scripts/check_policy_mount.py tests/unit/test_policy_mount.py
uv run pytest tests/unit/test_policy_mount.py -v
export INFRA="$HOME/Documents/workspace/infra/k8s-manifests/vmubtkube-a"
uv run python -m scripts.check_policy_mount "$INFRA"
```

- [ ] **Step 2: Verify existing proxies.** Confirm all eight HTTPProxies on `vmubtkube-a` `main` keep `caSecret`, `crlSecret: projectcontour/pki-crl`, extensionRef, Vikunja `withRequestBody`, WebSockets, and timeouts intact.
- [ ] **Step 3: Populate the reviewed access matrix in `$INFRA/python-envoy-authz-policies.yaml`.** Compare intended grants against `$INFRA/homelab-pki/tofu/locals.tf`:
  - Human users: `nick` (devices `nick-desktop`, `nick-ipad`, `nick-xps`, `nick-pixel7`, `nick-p11pro`, `office-pc`, `nick-mbp`) and `kara` (`kara-iphone`, `kara-ipad`) — get the owner's per-host grant table before merging.
  - Service certificates: scope `sleep-worker` ONLY to `ha.apps.somemissing.info` and `blackbox-exporter` ONLY to `rss.nickv.me` so enforcement closes `SECURITY.md` Finding #4 without breaking `sleep-analyzer` or blackbox probes.
  - Frigate public metrics: include `source_ip: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]` on `scrape` so PR #82 holds.
  - Keep any closed `rules: []` skeleton strictly in draft/offline form; **never merge `rules: []` to `vmubtkube-a` `main` alongside `POLICY_DIR`**.

```yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: authz-standard-v1, namespace: projectcontour}
immutable: true
data:
  standard.yaml: |
    version: 1
    hosts:
      ha.apps.somemissing.info:
        rules:
          # Plus reviewed human grants
          - {id: sleep-worker-ha, effect: permit, match: {uid: [sleep-worker], device: [sleep-worker]}}
      paseo.apps.somemissing.info: {rules: []}   # Replace with reviewed grants before merge
      papra.apps.somemissing.info: {rules: []}   # Replace with reviewed grants before merge
      mail.apps.somemissing.info: {rules: []}    # Replace with reviewed grants before merge
      sleep.apps.somemissing.info: {rules: []}   # Replace with reviewed grants before merge
      rss.nickv.me:
        rules:
          # Plus reviewed human grants
          - {id: blackbox-rss, effect: permit, match: {uid: [blackbox-exporter], device: [blackbox-exporter]}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: authz-integrations-v1, namespace: projectcontour}
immutable: true
data:
  integrations.yaml: |
    version: 1
    hosts:
      frigate.apps.somemissing.info:
        plugin: frigate_proxy
        rules:
          - id: scrape
            effect: permit
            public: true
            path: /api/metrics
            source_ip: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
          # Plus reviewed human grants
      vikunja.apps.somemissing.info: {plugin: vikunja, rules: []}  # Replace with reviewed grants before merge
```

- [ ] **Step 4: Rebase and update `$INFRA/python-envoy-authz.yaml` on current `origin/main`.** Keep every existing hardening setting intact (`automountServiceAccountToken: false`, `runAsNonRoot: true`, UID/GID/fsGroup `1000`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `HA_CRL`, `PYTHONDONTWRITEBYTECODE: "1"`, `/tmp` `emptyDir`, `timeoutPolicy.response: 15s`, `NetworkPolicy`, and `TLSCertificateDelegation`). Append these entries (coordinate with in-flight `feat/authz-*` gRPC client-cert branches):

```yaml
env:
  - {name: POLICY_DIR, value: /etc/envoy-authz/policy.d}
  - {name: DEVICE_DOMAIN, value: ha.apps.somemissing.info}
  - {name: FRIGATE_PROXY_HOST, value: frigate.apps.somemissing.info}
  - {name: VIKUNJA_HOST, value: vikunja.apps.somemissing.info}
volumeMounts:
  - {name: policy, mountPath: /etc/envoy-authz/policy.d, readOnly: true}
volumes:
  - name: policy
    projected:
      defaultMode: 0444
      sources:
        - configMap:
            name: authz-standard-v1
            optional: false
            items: [{key: standard.yaml, path: 10-standard.yaml}]
        - configMap:
            name: authz-integrations-v1
            optional: false
            items: [{key: integrations.yaml, path: 20-integrations.yaml}]
```

- [ ] **Step 5: Verify the projection and failure modes before merging.** Run `uv run python -m scripts.check_policy_mount "$INFRA"` and `(cd "$INFRA" && bash .ci/validate.sh)`. Expect a digest, eight matching hostnames, and clean manifest validation. In a temporary copy verify nonzero exits on duplicate projected paths, missing key, missing `crlSecret`, and mismatched FQDN.
- [ ] **Step 6: Commit separately.** Commit `scripts/check_policy_mount.py` and `tests/unit/test_policy_mount.py` in `python-envoy-authz`. Keep the `$INFRA` PR in draft until Stage 1 runs in production and the owner approves the real grants.

---

### Task 7: Roll out Stage 1 (opt-in) and Stage 2 (activate), verify both replicas, and rehearse rollback

**Files:** `$INFRA/python-envoy-authz.yaml` and `$INFRA/python-envoy-authz-policies.yaml`. Use the existing CI-published digest, Renovate + Mergify, and Argo CD GitOps flow. No direct cluster writes.

- [ ] **Step 1: Roll out Stage 1 safely with Mergify on.** Merge the opt-in `python-envoy-authz` PR (Tasks 1–6) to `main`. Wait for Woodpecker to push `:latest` and Renovate + Mergify + Argo CD to roll out the new image digest in `vmubtkube-a` while `POLICY_DIR` remains unset. Verify both replicas start cleanly, log that policy enforcement stays off, and keep serving existing traffic without errors. Check capacity for two replicas with required hostname anti-affinity before Stage 2 (if only two eligible nodes exist, use `strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: 1}}`).
- [ ] **Step 2: Confirm live fail-closed CRL revocation remains healthy.** `python-envoy-authz.yaml` wires `HA_CRL`, `configure_crl` fails closed on empty/unparseable/`nextUpdate`-less/expired CRLs (PR #81), all eight HTTPProxies enforce `crlSecret: projectcontour/pki-crl` (`vmubtkube-a` #1712), `early_regenerate = "72h"` refreshes the CRL early, and `PkiCrlRefreshStale` monitors refresh health. Removing a PKI Secret alone still does not revoke a leaf (add its serial to `local.revoked_serials`), and existing Vikunja sessions/tokens outlive revocation until expiry.
- [ ] **Step 3: Activate Stage 2 in `vmubtkube-a`.** Once the Stage 1 image runs on both replicas and the owner has signed off on every host's grants in `python-envoy-authz-policies.yaml`, merge the `$INFRA` PR (`python-envoy-authz.yaml` + `python-envoy-authz-policies.yaml`) after passing `check_policy_mount.py` and `bash .ci/validate.sh`. During the roll, old pods stay on legacy mode until drained. Do not consider a restriction active until all old endpoints drain.
- [ ] **Step 4: Verify active state using read-only checks.** Expect two ready replicas, only new pod IPs on the service, and identical policy digests matching preflight.

```bash
kubectl -n projectcontour rollout status deployment/python-envoy-authz --timeout=5m
kubectl -n projectcontour get pods -l app=python-envoy-authz -o wide
kubectl -n projectcontour get endpointslice -l kubernetes.io/service-name=python-envoy-authz
kubectl -n projectcontour logs -l app=python-envoy-authz --prefix --tail=-1 | grep 'Loaded policy digest='
```

- [ ] **Step 5: Prove outcomes across both replicas.**
  - Allowed and denied devices sharing a UID; fingerprint forbid alongside a renewed leaf; permitted passthrough without header mutation.
  - Frigate `/api/metrics` without a cert from an RFC1918 IPv4 source succeeds (injecting `X-Proxy-Secret`); public IPv4, IPv6, adjacent path (`/api/metrics?x=1`, `/api/metrics/`), and invalid cert deny.
  - Service certs: `sleep-worker` succeeds on `ha.apps.somemissing.info` and gets 403 on the other seven hosts; `blackbox-exporter` succeeds on `rss.nickv.me` (blackbox probe green) and gets 403 on the other seven hosts.
  - Vikunja browser bootstrap, callback, and API access succeed for permitted devices (with `Cache-Control: no-store` on `/oauth/authorize` and token responses), and an excluded device carrying a cached bearer gets 403 before federation.
- [ ] **Step 6: Rehearse failure and recovery.** Confirm a malformed policy file stops a new pod from starting and a missing non-optional ConfigMap key stops mounting. For policy rollback, revert the Deployment to the previous immutable ConfigMap names while keeping `POLICY_DIR` set. For an emergency engine rollback during Stage 2, unset `POLICY_DIR` in `python-envoy-authz.yaml` (no image-pin conflict with Renovate/Mergify); because unsetting `POLICY_DIR` restores the broad certificate gate, prefer fixing the policy or closing the affected host when practical.

---

### Task 8: Stage 3 — Post-migration cleanup (after production verification)

**Files:** Edit `envoy_authz/config.py`, `envoy_authz/grpc_service.py`, `tests/unit/test_policy_check.py`, `README.md`, `docs/federation.md`, `SECURITY.md`. Run only after Stage 2 has run cleanly in production through the rollback window and `POLICY_DIR` is live on `vmubtkube-a`.

- [ ] **Step 1: Make `POLICY_DIR` mandatory.** Change `Settings.policy_dir` default from `None` to `"/etc/envoy-authz/policy.d"` (type `str`, rejecting empty/whitespace strings at startup).
- [ ] **Step 2: Delete the legacy authorization path.** Remove `_check_legacy`, hardcoded `FRIGATE_HOST`, and the procedural `_is_rfc1918_ipv4` Frigate `/api/metrics` bypass from `envoy_authz/grpc_service.py`. Run `rg -n 'FRIGATE_HOST|frigate_metrics_bypass|/api/metrics|_check_legacy|http.host ==|host ==' envoy_authz/grpc_service.py` and expect no matches.
- [ ] **Step 3: Clean up tests and docs.** Remove legacy-mode-only tests, add a startup test confirming a missing default `POLICY_DIR` fails startup, update `README.md` and `docs/federation.md` to drop Stage 1 opt-in wording, and update `SECURITY.md` Finding #4 to **Fixed** (and note the enforced UID charset in the residual-risk section).
- [ ] **Step 4: Verify and merge.** Run `uv run ruff check .`, `uv run --no-sync python -I scripts/gen_protos.py`, `uv run pytest`, and a `docker build` + `--read-only` smoke test. Merge to `main`; because `vmubtkube-a` already sets `POLICY_DIR` and mounts the projected ConfigMaps, Renovate and Mergify promote the cleanup image safely.

## Completion criteria

All eight protected hostnames, both service-certificate scopes (`sleep-worker`, `blackbox-exporter`), and the RFC1918-restricted public Frigate metrics rule live in Git. Adding a passthrough policy host or changing a grant requires only configuration. After Stage 3, no hardcoded host/path branch or successful certificate verification alone can grant access. Missing policy, unknown selectors, invalid CIDRs, credential destination drift, missing `crlSecret`/`HA_CRL`, unknown hosts, and Cedar errors fail closed. Header overwrite (`append` unset), `Cache-Control: no-store`, `_sanitize_path` truncation, `uv` lock checks, and hardened non-root image builds all stay intact.
