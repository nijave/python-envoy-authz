# Cedar Application ACLs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every access grant, including public endpoints, reviewable in YAML and enforce it against the verified client certificate and the application selected by hostname.

**Architecture:** Load a directory of strict YAML documents as one immutable Cedar policy set before gRPC starts serving. Index the configured applications by hostname, extract certificate facts, then evaluate one Cedar request. Only an allow can reach the configured response handler, which can still refuse a request if federation fails.

**Tech Stack:** Python 3.12+ (image and CI 3.15), Poetry, Pydantic 2, PyYAML, cryptography, cedarpy 4.12.2, pytest, Contour HTTPProxy, projected Kubernetes ConfigMaps, Argo CD.

---

## Scope and decisions

This is a plan. The example grants use test identities. They do not assign household permissions. The real deployment lives in `~/Documents/workspace/infra/k8s-manifests/vmubtkube-a` (called `INFRA` below). This repository's `k8s.yaml` is an example. Run application commands from the root of `python-envoy-authz`.

1. An administrator writes structured YAML. The application owns the finite certificate field vocabulary, Cedar schema and compiler. No raw Python, template evaluation, configurable X.509 OIDs, secrets, arbitrary headers or Cedar source in a rule. Changing access never requires reissuing a certificate.
2. A drop-in may define groups, applications or both. One document owns each application and its complete list of rules. A shared group can span applications. Duplicate keys, owners, rule IDs and unknown references fail startup. This prevents losing an isolated deny file while retaining the same app's allow file. A missing app cannot grant access.
3. Each rule targets its enclosing application. Alternatives within a selector are OR, different selectors are AND, matching permits are additive, any matching forbid wins. No match means HTTP 403. A device selector requires a UID or group constraint to bind ownership. A fingerprint identifies one issuance. UID and device grants survive renewal. A user grant covers new devices too. For device allowlists, omit the broader user grant.
4. `public: true` requires an exact raw HTTP path. It applies both with and without a verified certificate. Keep the current Frigate `/api/metrics` behavior for absent certificates and all methods. A query string, trailing slash or prefix match does not count. Reject a supplied invalid certificate even here, a deliberate tightening. Do not enable public access on a federated application.
5. Only policy can say yes. Verification, invalid input, unknown host, missing configuration and backend failures may say no. No legacy “valid cert means allow” mode or compiled-in exception. Routing is separate from authorization. Protocol-specific callback paths stay inside the already-authorized Vikunja handler.
6. Require a complete startup snapshot. Use versioned immutable ConfigMaps and a Deployment rollout. No watcher, Kubernetes API client, request-time filesystem I/O or dependence on Reloader discovering projected volumes. All policy writers control authorization and must have the same review permissions as the authz deployment.

### What replaces the existing branches

| Current behavior in `envoy_authz/grpc_service.py` | Replacement | Proof |
|---|---|---|
| Lines 186–196 grant on an exact Frigate host/path or any verified cert | Exact path becomes an explicit public rule. Verification supplies facts only. | Delete or move `scrape` in YAML and repeat the same request. |
| Lines 223–235 inject a secret by hostname | A Cedar allow selects the app's `frigate_proxy` response. A separate startup binding limits where the secret can go. | A policy denial returns 403 before header construction. |
| Lines 236–371 select federation using the host and otherwise pass through | Explicit `vikunja` and `passthrough` responses. Provider hosts only validate the credential destination at startup. | A denied device cannot reuse an already cached bearer. |
| Denial can be bypassed by adding procedural allow branches | Keep the only success response builder downstream of the decision. | Review the focused tests and inspect all call sites of `_ok` and `_federate` in Task 4. |

### Example files under /etc/envoy-authz/policy.d

`10-groups.yaml`

```yaml
version: 1
groups:
  household: [alice, bob]
```

`20-apps.yaml`

```yaml
version: 1
applications:
  frigate:
    host: frigate.example.test
    response: frigate_proxy
    rules:
      - id: scrape
        effect: permit
        public: true
        path: /api/metrics
      - id: household-cameras
        effect: permit
        match: {group: [household]}
      - id: shared-tablet
        effect: forbid
        match: {uid: [alice], device: [tablet]}
  paseo:
    host: shell.example.test
    response: passthrough
    rules:
      - id: managed-desktop
        effect: permit
        match: {uid: [alice], device: [desktop], organization: [homelab]}
  vikunja:
    host: tasks.example.test
    response: vikunja
    rules:
      - id: tasks
        effect: permit
        match: {group: [household]}
      - id: exclude-one-issuance
        effect: forbid
        match:
          sha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
```

Removing `scrape` must close anonymous access with no Python change. Giving a different test application the same rule must open exactly that path there. Changing `response` alone must never grant access.

## File map and migration boundary

| File | Responsibility |
|---|---|
| `envoy_authz/policy_facts.py` | Strict certificate projection separate from best-effort `identity.py` logging |
| `envoy_authz/policy_files.py` | Typed YAML, duplicate detection, whole-directory checks and digest |
| `envoy_authz/policy.py` | Cedar compilation, validation, one evaluation and a local preflight command |
| `envoy_authz/config.py`, `envoy_authz/grpc_service.py` | Settings, startup wiring, response dispatch and telemetry |
| `tests/unit/test_policy_{facts,files}.py`, `tests/unit/test_policy.py`, `tests/unit/test_policy_check.py` | Independent behavioral tests |
| `tests/conftest.py`, existing Check tests, `tests/fixtures/policy.d/` | Run current workflows with explicit policies |
| `README.md`, `docs/federation.md`, `docker-compose.vikunja.yml`, `k8s.yaml` | Operator contract and runnable examples |
| `$INFRA/python-envoy-authz.yaml`, `$INFRA/python-envoy-authz-policies.yaml` | Actual mounts, per-host policy and controlled cutover |

Keep the current image pinned until the projected files are mounted and checked against the existing protected hostnames. Stage those changes while the old image ignores them. Do not merge an automated image bump ahead of the configuration.

### Task 1: Extract authenticated policy facts

**Files:** Create `envoy_authz/policy_facts.py` and `tests/unit/test_policy_facts.py`. Read `$INFRA/homelab-pki/tofu/{locals,devices}.tf` and `tests/conftest.py:_build_signed_cert`.

- [ ] **Step 1: Write the identity contract tests.** Use real generated leaves. The PKI sets UID to the person, one DNS SAN to the device FQDN and CN to the same FQDN by default. Use the SAN for device identity even if a future CN override changes the display name.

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

- [ ] **Step 2: Run** `poetry run pytest tests/unit/test_policy_facts.py -v`. Expect missing module.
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

- [ ] **Step 4: Run** `poetry run pytest tests/unit/test_policy_facts.py tests/unit/test_subject.py -v`. Expect both suites green. Keep email, name and display fields out of the authorization vocabulary.
- [ ] **Step 5: Commit** `git add envoy_authz/policy_facts.py tests/unit/test_policy_facts.py && git commit -m "feat: derive policy facts from verified client certificates"`.

### Task 2: Load a complete YAML directory

**Files:** Create `envoy_authz/policy_files.py` and `tests/unit/test_policy_files.py`. Put the two example YAML blocks verbatim into `tests/fixtures/policy.d/10-groups.yaml` and `tests/fixtures/policy.d/20-apps.yaml`.

- [ ] **Step 1: Exercise projected symlinks, malformed documents, duplicate keys and cross-file conflicts.**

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
    assert set(bundle.applications) == {"paseo", "frigate", "vikunja"}
    assert digest == read_bundle(SAMPLES)[1]

@pytest.mark.parametrize("bad", [
    "", "version: 1\nversion: 1", "version: 1\nunknown: true",
    "version: 1\ngroups: {household: [eve]}",
    "version: 1\ngroups: {g: [true]}", "version: 1\n---\nversion: 1",
    (SAMPLES / "20-apps.yaml").read_text(),
])
def test_no_partial_load(tmp_path, bad):
    for file in SAMPLES.glob("*.yaml"):
        (tmp_path / file.name).write_bytes(file.read_bytes())
    (tmp_path / "99-extra.yml").write_text(bad)
    with pytest.raises(ValueError):
        read_bundle(tmp_path)

def test_empty_or_unresolved(tmp_path):
    with pytest.raises(ValueError):
        read_bundle(tmp_path)
    (tmp_path / "apps.yaml").write_bytes((SAMPLES / "20-apps.yaml").read_bytes())
    with pytest.raises(ValueError):
        read_bundle(tmp_path)
```

- [ ] **Step 2: Run** `poetry run pytest tests/unit/test_policy_files.py`. Expect missing loader.
- [ ] **Step 3: Define the v1 grammar.** Restrict policy literals to simple printable tokens so the compiler never receives Cedar syntax. Reject empty selectors, duplicate IDs, unknown fields, unowned device rules and unresolved groups. A missing optional O or OU produces an empty set and matches neither permit nor forbid selectors. If an attribute must be present for access, require it in the permit itself.

```python
import hashlib
import re
from pathlib import Path
from typing import Annotated, Literal
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .policy_facts import FIELDS, LABEL, UID

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")]
Values = Annotated[list[str], Field(min_length=1)]

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

class Rule(Strict):
    id: Name
    effect: Literal["permit", "forbid"]
    public: bool = False
    path: str | None = None
    match: dict[str, Values] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check(self):
        if self.public:
            if not self.path or self.match or self.effect != "permit":
                raise ValueError("public requires an exact path and no selectors")
        elif not self.match:
            raise ValueError("authenticated rule requires selectors")
        if self.path is not None and not re.fullmatch(r"/[A-Za-z0-9._/-]*", self.path):
            raise ValueError("invalid raw path")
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

class Application(Strict):
    host: str
    response: Literal["passthrough", "frigate_proxy", "vikunja"]
    rules: list[Rule]

class Document(Strict):
    version: int = Field(ge=1, le=1)
    groups: dict[Name, Values] = Field(default_factory=dict)
    applications: dict[Name, Application] = Field(default_factory=dict)
```

- [ ] **Step 4: Implement whole-directory loading.** Use a local SafeLoader subclass. Reject YAML merges and aliases to avoid implicit overwrites. Resolve the projected generation once, ignore hidden entries and reject stray visible files. Never catch a read failure and proceed with fewer rules.

```python
class Loader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("aliases disabled")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if key.tag != "tag:yaml.org,2002:str" or key.value in seen:
                raise ValueError("duplicate or non-string key")
            seen.add(key.value)
        return super().construct_mapping(node, deep)

def read_bundle(root: Path):
    data = root / "..data"
    base = data.resolve(strict=True) if data.is_symlink() else root
    merged = Document(version=1)
    digest = hashlib.sha256()
    for file in sorted(base.iterdir()):
        if file.name.startswith("."):
            continue
        if file.suffix not in {".yaml", ".yml"} or not file.is_file():
            raise ValueError(f"unexpected entry {file.name}")
        raw = file.read_bytes()
        digest.update(file.name.encode() + b"\0" + hashlib.sha256(raw).digest())
        try:
            doc = Document.model_validate(yaml.load(raw, Loader=Loader))
        except (yaml.YAMLError, ValueError) as exc:
            raise ValueError(f"invalid policy file {file.name}") from exc
        if not doc.groups and not doc.applications:
            raise ValueError(f"empty policy file {file.name}")
        for target, source in [(merged.groups, doc.groups), (merged.applications, doc.applications)]:
            if target.keys() & source.keys():
                raise ValueError(f"duplicate definition in {file.name}")
            target.update(source)
    if not merged.applications:
        raise ValueError("no applications")
    if any(not UID.fullmatch(u) for users in merged.groups.values() for u in users):
        raise ValueError("invalid group member")
    hosts, ids = set(), set()
    for app in merged.applications.values():
        if app.host in hosts or not all(LABEL.fullmatch(s) for s in app.host.split(".")):
            raise ValueError("duplicate or invalid host")
        hosts.add(app.host)
        for rule in app.rules:
            if rule.id in ids or set(rule.match.get("group", [])) - merged.groups.keys():
                raise ValueError(f"duplicate rule or unknown group in {rule.id}")
            if rule.public and app.response == "vikunja":
                raise ValueError("federation requires authentication")
            ids.add(rule.id)
    return merged, digest.hexdigest()
```

- [ ] **Step 5: Run** `poetry run pytest tests/unit/test_policy_files.py -v`. Expect all cases green. Explicit `rules: []` closes an application. A missing `rules` key is invalid.
- [ ] **Step 6: Commit** `git add envoy_authz/policy_files.py tests/unit/test_policy_files.py tests/fixtures/policy.d/10-groups.yaml tests/fixtures/policy.d/20-apps.yaml && git commit -m "feat: validate policy drop-ins as one configuration"`.

### Task 3: Compile and evaluate a single Cedar policy set

**Files:** Modify `pyproject.toml`, `poetry.lock`. Create `envoy_authz/policy.py` and `tests/unit/test_policy.py`.

- [ ] **Step 1: Add the dependency and verify the runtime target.** Run `poetry add 'cedarpy==4.12.2'` then `poetry run python -c 'from cedarpy import PolicySet, is_authorized, validate_policies'`. Inspect the lockfile for unrelated changes. Check the Python 3.15 image build and CI on each deployed CPU architecture since this is a native extension.
- [ ] **Step 2: Specify the behavior.** Use the [policy fixtures](../../../tests/fixtures/policy.d/) and synthetic certificate facts in [test_policy.py](../../../tests/unit/test_policy.py). Verify UID, device, group and fingerprint matches, both rule orders for a matching forbid, and the exact raw metrics path. Move the public rule between applications and rerun the same requests to prove the policy alone changes access.
- [ ] **Step 3: Test hostname selection.** Run `poetry run pytest tests/unit/test_policy.py`. The engine takes the authority, raw path and verified facts. Expect missing hosts, unknown hosts, malformed authorities, leading-zero ports and ports outside 1–65535 to deny. Check that mixed case and valid ports select the same application. Duplicate policy hosts must fail startup.
- [ ] **Step 4: Compile and index once.** In [policy.py](../../../envoy_authz/policy.py), index each validated host by its lowercase DNS name. Use the matching YAML application name as the Cedar resource ID. Compile only validated fields and literals. Use the UID as principal and expand group membership into a set of names. Keep the full raw path for exact comparisons. The public principal has empty attribute sets. Require verification on every authenticated rule. Validate the generated policies against the Cedar schema before serving.
- [ ] **Step 5: Verify the error path.** Exercise Cedar exceptions and a result with both an allow and diagnostic errors. Both must deny. Verify unmatched requests, unknown hosts and empty rule sets cannot select a response.
- [ ] **Step 6: Run** `poetry run pytest tests/unit/test_policy*.py -v` and `poetry run python -m envoy_authz.policy tests/fixtures/policy.d`. Expect green and a SHA-256 digest followed by `frigate paseo vikunja`, without CA material, a server or provider secrets.
- [ ] **Step 7: Commit** `git add pyproject.toml poetry.lock envoy_authz/policy.py tests/unit/test_policy.py && git commit -m "feat: compile application ACLs into a single Cedar decision"`.

### Task 4: Replace the procedural Check gate and dispatch responses only after allow

**Files:** Modify `envoy_authz/config.py`, `envoy_authz/grpc_service.py`, `tests/conftest.py`, `tests/unit/test_check.py`, `tests/unit/test_grpc_span.py`, `tests/integration/test_check.py`. Create `tests/unit/test_policy_check.py`. Keep `envoy_authz/__main__.py` lifecycle and `envoy_authz/federator/` protocol implementations.

- [ ] **Step 1: Build a test-only deployment policy.** In `tests/conftest.py`, add `import yaml` with the third-party imports, add the following fixture, take `service_policy` in `ha_config` and pass `policy_dir=str(service_policy)` and `frigate_proxy_host="frigate.apps.somemissing.info"` to its Settings. Build requests with the normal Envoy HTTP authority and no application context.

```python
TEST_APPS = {
    "vikunja.example.com": ("vikunja", "vikunja"),
    "frigate.apps.somemissing.info": ("frigate", "frigate_proxy"),
    "other.example.com": ("other", "passthrough"),
    "home.apps.somemissing.info": ("home", "passthrough"),
    "home-assistant.apps.somemissing.info": ("ha", "passthrough"),
    "example.somemissing.info": ("example", "passthrough"),
}

@pytest.fixture(scope="session")
def service_policy(tmp_path_factory):
    root = tmp_path_factory.mktemp("service-policy")
    apps = {}
    for host, (name, response) in TEST_APPS.items():
        if response == "vikunja":
            continue
        rules = [{"id": name, "effect": "permit", "match": {"uid": ["nick", "email-client", "mixed-case"]}}]
        if name == "frigate":
            rules.append({"id": "scrape", "effect": "permit", "public": True, "path": "/api/metrics"})
        apps[name] = {"host": host, "response": response, "rules": rules}
    (root / "service.yaml").write_text(yaml.safe_dump({"version": 1, "applications": apps}))
    return root
```

- [ ] **Step 2: Write end-to-end gate regressions.** Exercise [AuthorizationService.Check](../../../envoy_authz/grpc_service.py) using real test certificates. Verify a known hostname works without context. Supply conflicting context, application and forwarded-host headers and verify the same response profile. An unknown host must always deny even if a header names a permitted application. Removing the public rule must close metrics. A forbidden device must fail before federation, including with a cached bearer.

Cover these cases in [test_policy_check.py](../../../tests/unit/test_policy_check.py). Keep the original federation fixture intact and load a fresh service with a per-device forbid. Make the test fail if the federation handler runs.

- [ ] **Step 3: Run** `poetry run pytest tests/unit/test_policy_check.py -x`. Expect the old metrics exception to allow or the new configuration fields to be missing.
- [ ] **Step 4: Wire startup before readiness.** Add these Settings fields. The proxy host is an independent limit on the destination of a credential. It cannot authorize any request. Give `AuthorizationService.__init__` the code below after `self._config = config`. Construction happens once inside `register_services`, after provider setup and before `server.start()`. Avoid loading twice via `load_config()`, called by both main and lifespan.

```python
policy_dir: str = "/etc/envoy-authz/policy.d"
device_domain: str = "ha.apps.somemissing.info"
frigate_proxy_host: str | None = None
```

```python
from pathlib import Path
from .policy import Engine
from .policy_facts import certificate_facts
```

```python
if not config.settings.policy_dir.strip():
    raise ValueError("empty policy directory")
self._policy = Engine(Path(config.settings.policy_dir))
for app in self._policy.apps.values():
    if app.response == "frigate_proxy" and app.host != config.settings.frigate_proxy_host:
        raise ValueError("unbound proxy credential destination")
    if app.response == "vikunja" and (
        not config.settings.federation() or _vikunja is None or _SESSIONS is None
        or get_provider("vikunja") is None
        or provider_for_host(app.host) is not get_provider("vikunja")
    ):
        raise ValueError("unbound federation destination")
logger.info("Loaded policy digest=%s apps=%s", self._policy.digest, sorted(self._policy.apps))
```

Keep the session-scoped TLS fixture federation-free. In `grpc_servicer`, add `service_policy` as a fixture argument and replace `servicer = AuthorizationService(ha_config)` after `init_federator` with this isolated copy. Keep providers.yaml outside the policy directory.

```python
# grpc_servicer after init_federator
from dataclasses import replace
root = tmp_path / "policy.d"
root.mkdir()
doc = yaml.safe_load((service_policy / "service.yaml").read_text())
doc["applications"]["vikunja"] = {
    "host": "vikunja.example.com", "response": "vikunja",
    "rules": [{"id": "tasks", "effect": "permit", "match": {"uid": ["nick", "email-client", "mixed-case"]}}],
}
(root / "fed.yaml").write_text(yaml.safe_dump(doc))
settings = ha_config.settings.model_copy(update={"providers_file": str(p), "policy_dir": str(root)})
servicer = AuthorizationService(replace(ha_config, settings=settings))
```

- [ ] **Step 5: Replace the authorization branch, including the bypass.** Remove `FRIGATE_HOST` and hardcoded path grants from `grpc_service.py`. Verify any supplied leaf and extract facts. A failure must deny even on public paths. Use only `attributes.request.http.host` to find the application. Pass the raw path and verified facts or anonymous state into policy. Deny without credentials on any failure. Dispatch a permit through the matching response profile. Record the policy decision, known application name and anonymous access flag on the span. Omit query strings from telemetry and redact sensitive headers.
- [ ] **Step 6: Extract the existing federation block mechanically.** Start the following method immediately before `_maybe_app_oauth`. Move the existing block starting at the `try` around `derive_subject(client_cert, identity)` through the `allowed-through-client-bearer` log (original lines 248–371) into it, dedented by eight spaces. End the method with `return _ok(return_headers)`. Preserve OAuth interception, callbacks, bootstrap, cache, token handling and 401/503 semantics. Keep `provider_for_host` exclusively as a startup credential destination check. No branch may call the handler from a denied request.

```python
    def _federate(self, request, client_cert, identity, headers, path):
        provider = get_provider("vikunja")
        if client_cert is None or provider is None or _vikunja is None or _SESSIONS is None:
            return _forbidden()
        return_headers = []
```

- [ ] **Step 7: Update the existing regression expectations.** Move the test host literal out of production code. The Home Assistant test is a policy-listed passthrough app with no federation provider. Keep its client bearer preservation assertion. The no-UID case now fails at the ACL layer with 403, while downstream credential failures retain 401. In `tests/unit/test_check.py` make exactly the following substitutions.

```diff
-    # A trusted cert with no uid RDN passes the mTLS gate but cannot be
-    # provisioned: keying on its per-device CN would fork the user, so
-    # federation must deny rather than fall through to get_bearer.
+    # A verified leaf without a UID fails policy identity before federation.
@@ def test_check_denies_federation_when_cert_has_no_uid
-    assert resp.denied_response.status.code == http_status_pb2.StatusCode.Unauthorized
+    assert resp.denied_response.status.code == http_status_pb2.StatusCode.Forbidden
@@ def test_check_frigate_path_still_injects_x_proxy_secret
-        host=grpc_service.FRIGATE_HOST,
+        host="frigate.apps.somemissing.info",
@@
-def test_unlisted_host_is_allowed_without_injection(
+def test_permitted_passthrough_app_preserves_client_bearer(
```

Replace the last test's obsolete docstring with `"""A permitted app without a provider preserves the client's own token."""`. In `tests/integration/test_check.py` replace the production constant import with `FRIGATE_HOST = "frigate.apps.somemissing.info"`. In `tests/unit/test_grpc_span.py` replace the old bypass assertion with:

```python
assert attrs["authz.public_access"] is False
assert attrs["authz.application"] == "example"
```

- [ ] **Step 8: Check the cutover.** Run `poetry run pytest tests/unit/test_policy_check.py tests/unit/test_check.py tests/unit/test_grpc_span.py tests/integration/test_check.py -v`. Expect the same Frigate proxy secret on public metrics and authorized authenticated requests, 403 without that rule, existing bootstrap and OAuth behavior after allow, and no credentials or callback on deny. Run `rg -n 'FRIGATE_HOST|frigate_metrics_bypass|/api/metrics|http.host ==|host ==' envoy_authz/grpc_service.py`. Expect no matches. Remove stale comments describing auth as certificate-only in `grpc_service.py` and `__main__.py`. Federation disabled means only non-federated response profiles can be configured.
- [ ] **Step 9: Commit** `git add envoy_authz/config.py envoy_authz/grpc_service.py envoy_authz/__main__.py tests/conftest.py tests/unit/test_check.py tests/unit/test_grpc_span.py tests/unit/test_policy_check.py tests/integration/test_check.py && git commit -m "feat: require a Cedar allow before dispatching any upstream response"`.

### Task 5: Make examples and local federation usable with mandatory policy

**Files:** Modify `README.md`, `docs/federation.md`, `docker-compose.vikunja.yml`, `tests/integration/test_integration_vikunja.py`, `k8s.yaml`. Create `examples/policy.d/tasks.yaml`.

- [ ] **Step 1: Add a contract test to `tests/unit/test_policy.py`.** Run `poetry run pytest tests/unit/test_policy.py -k compose` and expect the missing examples directory.

Verify the example permits the sample UID at `vikunja.local`, denies anonymous access, and works without context extensions.

- [ ] **Step 2: Write the local fixture.** Use an operator-supplied UID that matches the test certificate when running Compose. Set the test request's host to `vikunja.local`. Append `- ./examples/policy.d:/etc/envoy-authz/policy.d:ro` to the federator's existing Compose volumes.

```yaml
version: 1
applications:
  vikunja:
    host: vikunja.local
    response: vikunja
    rules:
      - id: local-user
        effect: permit
        match: {uid: [alice]}
```

- [ ] **Step 3: Keep the example Kubernetes manifest self-contained.** Add this ConfigMap to `k8s.yaml` in the example Deployment's namespace. Append `{name: acl, mountPath: /etc/envoy-authz/policy.d, readOnly: true}` to its container's `volumeMounts` and `{name: acl, configMap: {name: example-acl}}` to the pod's `volumes`. Show the corresponding HTTPProxy FQDN and extension reference in README. Never package sample grants as image defaults.

```yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: example-acl, namespace: projectcontour}
data:
  demo.yaml: |
    version: 1
    applications:
      demo:
        host: demo.example.test
        response: passthrough
        rules:
          - id: demo-user
            effect: permit
            match: {uid: [alice]}
```

- [ ] **Step 4: Document the startup contract.** In README include the example files, selector semantics, exact path behavior, validation and digest command from Task 3, and the operational text below. In `docs/federation.md` replace any promise of global passthrough with the second paragraph.

> Set POLICY_DIR to a read-only directory of version 1 YAML files. The default is /etc/envoy-authz/policy.d. DEVICE_DOMAIN defaults to ha.apps.somemissing.info. FRIGATE_PROXY_HOST must equal the configured destination for the proxy secret. Missing policy stops startup. Restart the service after replacing the full policy set.
>
> The request hostname selects a unique application from policy. Cedar evaluates every request before federation, including requests carrying a cached bearer. A passthrough response preserves the client's credentials. The vikunja response requires a bound provider. Federation and policy permissions remain independent.

- [ ] **Step 5: Run** `poetry run ruff check --fix envoy_authz/policy*.py tests/unit/test_policy*.py envoy_authz/grpc_service.py tests/conftest.py`, `poetry run ruff format envoy_authz/policy*.py tests/unit/test_policy*.py envoy_authz/grpc_service.py tests/conftest.py`, `poetry run ruff check .`, `poetry run pytest`, `docker compose -f docker-compose.vikunja.yml config --quiet` and `docker build -t python-envoy-authz:policy-check .`. Expect green, with the operator-supplied live Vikunja test skipped unless configured. Run `docker run --rm --entrypoint python python-envoy-authz:policy-check -c 'import cedarpy'` to prove the deployed Python ABI can load the extension.
- [ ] **Step 6: Commit** `git add README.md docs/federation.md docker-compose.vikunja.yml tests/integration/test_integration_vikunja.py k8s.yaml examples/policy.d/tasks.yaml tests/unit/test_policy.py && git commit -m "docs: exercise policy-based routing in local deployments"`. Include formatting changes in their owning commits.

### Task 6: Check existing Contour hosts and stage the immutable projected policy

**Files:** Work in `$INFRA` for these commits. Modify `python-envoy-authz.yaml` and inspect the seven HTTPProxies below. Leave their configuration unchanged. Create `python-envoy-authz-policies.yaml`. The root app consumes top-level Kubernetes resources. Papra has its own Argo Application. Do not place bare policy YAML in either Argo source directory. Use YAML strings inside ConfigMaps in `projectcontour`, including for apps in other namespaces.

| HTTPProxy source | application | host | response |
|---|---|---|---|
| `proxy_homeassistant.yaml` | homeassistant | ha.apps.somemissing.info | passthrough |
| `proxy_frigate_apps_somemissing_info.yaml` | frigate | frigate.apps.somemissing.info | frigate_proxy |
| `proxy_vikunja_apps_somemissing_info.yaml` | vikunja | vikunja.apps.somemissing.info | vikunja |
| `proxy_paseo_apps_somemissing_info.yaml` | paseo | paseo.apps.somemissing.info | passthrough |
| `papra/proxy.yaml` | papra | papra.apps.somemissing.info | passthrough |
| `snappymail.yaml` | snappymail | mail.apps.somemissing.info | passthrough |
| `selfoss.yaml` | selfoss | rss.nickv.me | passthrough |

- [ ] **Step 1: Add a local cross-repository preflight.** In [check_policy_mount.py](../../../scripts/check_policy_mount.py), reconstruct the required, read-only projection from the Deployment and immutable ConfigMaps. Reject unsafe paths, duplicate projected filenames, optional sources, missing keys and unmounted data. Load the reconstructed directory with the production engine. Compare its hostnames to the unique FQDNs of all HTTPProxies using this extension, including nested manifests. Reject missing or extra hosts, disabled authorization, fail-open configuration and missing TLS client validation. Confirm both credential destinations independently. Print the digest and sorted policy names.

Run from the Python repository. Format and lint the new preflight before committing.

```bash
poetry run ruff check --fix scripts/check_policy_mount.py
poetry run ruff format scripts/check_policy_mount.py
export INFRA="$HOME/Documents/workspace/infra/k8s-manifests/vmubtkube-a"
poetry run python -m scripts.check_policy_mount "$INFRA"
```

Expect failure on missing `POLICY_DIR` before staging. Use safe loading for Kubernetes documents and the stricter application loader for their policy payloads.

- [ ] **Step 2: Verify existing proxies.** Keep the extension references, TLS client validation, optional certificate settings, Vikunja body forwarding, routes, WebSockets and timeouts intact. The hostname is the only application selector. No application metadata needs to be copied to a proxy.

- [ ] **Step 3: Prepare the initial access matrix for review.** Compare the intended grants against `homelab-pki/tofu/locals.tf`. Obtain the actual user/device-to-app assignments before activating enforcement. Do not infer an administrator, automatically grant all issued devices every application, or turn the test users into live accounts. Keep grants in one reviewed place. Preserve the exact public rule. Use this closed staging configuration until the intended grants are inserted. An app with no approved grants stays explicitly closed.

```yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: authz-standard-v1, namespace: projectcontour}
immutable: true
data:
  standard.yaml: |
    version: 1
    applications:
      homeassistant: {host: ha.apps.somemissing.info, response: passthrough, rules: []}
      paseo: {host: paseo.apps.somemissing.info, response: passthrough, rules: []}
      papra: {host: papra.apps.somemissing.info, response: passthrough, rules: []}
      snappymail: {host: mail.apps.somemissing.info, response: passthrough, rules: []}
      selfoss: {host: rss.nickv.me, response: passthrough, rules: []}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: authz-integrations-v1, namespace: projectcontour}
immutable: true
data:
  integrations.yaml: |
    version: 1
    applications:
      frigate:
        host: frigate.apps.somemissing.info
        response: frigate_proxy
        rules:
          - {id: scrape, effect: permit, public: true, path: /api/metrics}
      vikunja: {host: vikunja.apps.somemissing.info, response: vikunja, rules: []}
```

Add a `groups` map in either document or another explicitly projected file when needed. Use globally unique rule IDs. Keep the closed example offline until patched with the reviewed matrix. The two files map to Kubernetes resources in [the pod's namespace](https://kubernetes.io/docs/concepts/storage/projected-volumes/). With [immutable ConfigMaps](https://kubernetes.io/docs/concepts/configuration/configmap/#immutable-configmaps), every update creates a new name and changes the pod template. Retain previous names through the rollback window.

- [ ] **Step 4: Append these entries to the existing Deployment lists.** Do not replace TLS, OP signing key, CA, federation environment or secret references. Use required `items` with explicit, unique paths. Each source can contain several keys.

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

- [ ] **Step 5: Verify the projection and its failure cases before merging.** Run `poetry run python -m scripts.check_policy_mount "$INFRA"` and `(cd "$INFRA" && bash .ci/validate.sh)`. Expect a digest, seven matching hostnames, then clean manifest validation. In a temporary copy change both paths to `10-standard.yaml`, omit a key, and change a protected FQDN one at a time. Expect a nonzero exit in each case. Compare the actual grants to a reviewed allow/deny table including at least one case per app. The preflight validates wiring, not the human access decision.
- [ ] **Step 6: Commit separately.** In this repository run `git add scripts/check_policy_mount.py tests/unit/test_policy_mount.py && git commit -m "test: check projected ACLs against Contour bindings"`. In the infra repository stage only the following paths, with the old image digest still pinned.

```bash
cd "$INFRA"
git add python-envoy-authz.yaml python-envoy-authz-policies.yaml
git commit -m "feat: stage projected access policies for protected hosts"
```

### Task 7: Activate, verify both replicas and rehearse rollback

**Files:** `$INFRA/python-envoy-authz.yaml` for the image pin and later projection revisions. Use the existing CI-published digest and GitOps deployment process. No direct cluster writes.

- [ ] **Step 1: Establish prerequisites.** Confirm the root app and Papra have synced, all seven proxies are valid, the mounted snapshot matches the reviewed grants, and the new build is available. Check with `kubectl get httpproxy -A` and `kubectl -n projectcontour get pods -l app=python-envoy-authz -o wide`. Check capacity for the two replicas with required hostname anti-affinity before the roll. If only two eligible nodes are available, use `strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: 1}}` to avoid waiting forever for a third node, accepting one available replica during replacement.
- [ ] **Step 2: Treat revocation as a separate control.** The Deployment's HA_CRL env block is commented out and `configure_crl` skips an expired list on startup. A device grant or UID grant can still match an old issuance. Do not claim revocation from deleting a PKI Secret. Before relying on CRL enforcement, verify the CA, freshness, restart propagation and revoked-leaf denial on both replicas. Until then use explicit fingerprint forbids on affected apps and confirm the new revision everywhere. Do not silently change CA or CRL availability policy in this ACL rollout.
- [ ] **Step 3: Promote the validated image digest in a separate infra change.** Review `git diff -- python-envoy-authz.yaml`, run `bash .ci/validate.sh`, then `git add python-envoy-authz.yaml && git commit -m "feat: enforce reviewed application policies at ingress"`. During the first roll old replicas can still grant the old permissions. During later rolls old policy revisions remain in effect on old pods. Do not consider a restriction effective until all old endpoints have drained. Existing WebSockets and previously issued upstream credentials have separate lifetimes.
- [ ] **Step 4: Verify active state using read-only checks.** Expect two ready replicas, only new pod IPs on the service, and identical policy digests matching preflight.

```bash
kubectl -n projectcontour rollout status deployment/python-envoy-authz --timeout=5m
kubectl -n projectcontour get pods -l app=python-envoy-authz -o wide
kubectl -n projectcontour get endpointslice -l kubernetes.io/service-name=python-envoy-authz
kubectl -n projectcontour logs -l app=python-envoy-authz --prefix --tail=-1 | grep 'Loaded policy digest='
```

- [ ] **Step 5: Prove outcomes.** Use approved test clients against Contour and correlate requests to each serving pod. Check an allowed and denied device sharing a UID, an excluded fingerprint alongside a renewed leaf, and permitted passthrough without header mutation. Check Frigate metrics without a cert, adjacent path rejection and normal authenticated access. Confirm Vikunja browser bootstrap, callback and API access, then deny the same device with a cached bearer and confirm 403 without federation. For mandatory TLS clients, missing certs can fail at the TLS handshake before gRPC. Check that no policy author can disable authorization on a route unnoticed in preflight.
- [ ] **Step 6: Rehearse failure and recovery in staging.** A malformed file must prevent the new pod from serving. A missing non-optional key must prevent mounting. Revert the Deployment references to the last known-good ConfigMap names, keep the enforcing image. Repeat the digest and access checks. On first activation a rollback to the old image restores broad certificate-only admission. Prefer fixing the policy or temporarily closing the affected route if that would expose restricted apps.

## Completion criteria

All seven protected hostnames and the public exception are visible in Git. Adding a passthrough application or changing an access grant requires only configuration. No hardcoded host/path branch or successful certificate verification alone can produce an allow. Missing policy, unknown selectors, credential destination drift, missing or unknown host and Cedar errors fail closed. A policy-only change alters a real Check result in the tests. The actual grants, runtime image, Argo sync, per-pod verification and revocation status are recorded separately from the example fixtures.
