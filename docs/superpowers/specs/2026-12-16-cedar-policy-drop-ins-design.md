# Application access from client certificates and Cedar policies

Date: 2026-12-16 (updated 2026-12-20)

Status: Proposed for review

## Decision

Every request that passes through this Envoy `ext_authz` service needs an explicit
Cedar permit for the policy host selected by hostname. Administrators write
versioned YAML files in `/etc/envoy-authz/policy.d`. The service loads them
once at startup and runs them in process. A matching forbid wins over
every permit, regardless of file or rule order.

The test for this design is simple. An operator can remove the public Frigate
metrics rule, roll out a new policy revision and get a 403 for the same
anonymous request. Neither the Python image nor the HTTPProxy needs to change.
An operator can also restrict one device or service certificate to a single
host without changing its owner's other devices, reissuing a certificate or
creating a second Vikunja account.

Because `vmubtkube-a` keeps Renovate and Mergify automatic digest promotion
enabled for this image, enforcement rolls out in three backward-compatible
stages:

1. **Stage 1 (opt-in engine):** Ship Cedar support with `POLICY_DIR` unset by
   default (`None`). While `POLICY_DIR` stays unset, the service preserves its
   existing authorization behavior so automated image promotion acts as a safe
   no-op. Once an operator sets `POLICY_DIR` (even to an empty or whitespace
   string), Cedar mode runs strictly with no fallback to the legacy gate.
2. **Stage 2 (GitOps activation):** Stage reviewed grants in versioned
   immutable ConfigMaps in `vmubtkube-a` and set `POLICY_DIR` on the Deployment
   once the Stage 1 image runs in production.
3. **Stage 3 (post-migration cleanup):** After production verification and the
   rollback window, remove the legacy non-policy gate and make `POLICY_DIR`
   mandatory (defaulting to `/etc/envoy-authz/policy.d`).

## What changes

Today, [AuthorizationService.Check](../../../envoy_authz/grpc_service.py)
grants access on a verified certificate or a hardcoded RFC1918 IPv4 Frigate
`/api/metrics` exception. It then uses the host to select secret injection or
federation. The new design separates three responsibilities.

| Responsibility | Inputs | Result |
|---|---|---|
| Authentication | The leaf certificate Envoy observed, the configured CA, clientAuth EKU and the configured fail-closed CRL | Verified facts, no certificate, or a failure |
| Authorization | HTTP authority, raw path, downstream source IP, verified facts and policy snapshot | Deny, or permit for one policy host |
| Response plugin | The permitted host's configured plugin and existing backend configuration | Passthrough, Frigate header injection or Vikunja protocol handling |

Once an operator sets `POLICY_DIR`, only the middle step can grant access. A
failure at any step can stop the request. No credential, cached session, OAuth
callback or unclaimed provider host provides an alternate route around policy.
While enabled, Cedar mode has no fallback to the old certificate-only gate, and
Stage 3 removes the legacy branch altogether.

### Why structured YAML and Cedar

The Casbin sketch expressed simple grants compactly, but required a custom
matcher to combine user, device, IP and fingerprint identities. Native Cedar
lets authors express more conditions, at the cost of exposing a second
language inside YAML. Version 1 uses a small set of typed selectors (including
native Cedar `ipaddr` network matching) and compiles them to Cedar. This keeps
the review surface small and gives every policy host the same precedence and
error semantics. The cost is a compiler to maintain and a native Python
dependency (`cedarpy`) to ship as a prebuilt wheel in the hardened runtime
image.

## Policy authoring

These are synthetic examples. Each block is the entire content of one file.

`10-groups.yaml`

```yaml
version: 1
groups:
  household: [alice, bob]
```

`20-cameras.yaml`

```yaml
version: 1
hosts:
  cameras.example.test:
    plugin: frigate_proxy
    rules:
      - id: metrics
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
      - id: exclude-shared-tablet
        effect: forbid
        match: {uid: [alice], device: [tablet]}
```

`30-tools.yaml`

```yaml
version: 1
hosts:
  shell.example.test:
    rules:
      - id: managed-desktop
        effect: permit
        source_ip: [10.0.0.0/8, 192.168.0.0/16]
        match:
          uid: [alice]
          device: [desktop, laptop]
          organization: [homelab]
      - id: exclude-old-leaf
        effect: forbid
        match:
          sha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
```

Alice's tablet cannot view cameras even though Alice belongs to the household.
Bob's device named `tablet` still can. Anonymous requests to `/api/metrics` on
`cameras.example.test` succeed only from RFC1918 IPv4 addresses; public IPv4,
IPv6 and missing source addresses deny. Alice's desktop needs the right
organization and a matching LAN IP for Paseo, and the excluded leaf fails even
on that desktop. Adding a separate UID-only permit would extend access to
Alice's other devices. Put conditions that must hold together in **one rule**.

### Version 1 contract

- Each file contains one YAML mapping with integer `version: 1` and at least
  one group or policy host. Groups map names to nonempty lists of UIDs.
  Membership is direct. Rules in other files can reference any defined group.
- The top-level `hosts` mapping keys are canonical lowercase DNS hostnames,
  stored once and used for lookup and as the Cedar resource ID. Each host has
  an optional `plugin` and its complete `rules` list. Omitting `plugin`
  defaults to `passthrough`. Naming it explicitly works too. The loader rejects
  unknown plugin names and the unreleased `response` field.
  An empty `rules` list closes the host. Omitting the list is an error. A
  second file cannot extend or replace that host. Keeping permits and forbids
  together prevents a missing deny file from silently widening a host's grants.
- Group names and rule IDs use `[a-z][a-z0-9_-]{0,62}`.
  Hosts, group names and rule IDs must each be unique
  within their respective namespace across the snapshot.
- Each rule has an `id` and an `effect` of `permit` or `forbid`. Each identity
  selector inside `match` takes a nonempty list of strings and matches when any
  listed value equals any corresponding fact. All selectors and any `path` or
  `source_ip` constraints on the same rule must match.
- An optional `path` matches the exact raw Envoy HTTP path, including any
  query string. Policy paths start with `/` and contain only ASCII letters,
  digits, dots, underscores, hyphens and slashes. Thus `/api/metrics?x=1`
  and `/api/metrics/` do not match `/api/metrics`. The engine performs no
  decoding, prefix matching, query stripping or method filtering.
- An optional `source_ip` takes a nonempty list of IPv4 or IPv6 addresses or
  strict CIDR ranges (validated with `ipaddress.ip_network(..., strict=True)`,
  which accepts bare host addresses such as `10.0.0.1` or `::1` and canonical
  CIDRs such as `10.0.0.0/8` or `fd00::/8`, while rejecting CIDRs with host
  bits set or arbitrary strings). The compiler maps it to Cedar's `ipaddr`
  extension using `context has source_ip` and disjunctive
  `context.source_ip.isInRange(ip(...))` checks (compatible with Cedar
  4.12.2+). IPv4 and IPv6 ranges are disjoint in Cedar (an IPv4 CIDR does not
  match IPv6 or IPv4-mapped IPv6 addresses). A missing or unparseable
  downstream IP omits `source_ip` from context, so any rule requiring
  `source_ip` fails closed.
- Rule shapes:
  - A **public rule** requires `public: true`, `effect: permit`, an exact
    `path`, and no `match` block. It accepts an optional `source_ip` constraint
    (recommended for internal-only endpoints such as Frigate `/api/metrics`).
    It can match absent or verified credentials, and a matching authenticated
    or IP-based `forbid` still wins. Federation disallows public rules.
  - An **authenticated permit** (`public: false`, `effect: permit`) requires a
    nonempty `match` block and accepts optional `path` and `source_ip`
    constraints. It always requires `context.verified`.
  - A **forbid rule** (`public: false`, `effect: forbid`) requires a nonempty
    `match` block, a `source_ip` constraint, or both. When `match` is nonempty,
    the compiled rule requires `context.verified`; an IP-only `forbid` without
    `match` applies to both anonymous and authenticated requests from matching
    source IPs.

## Certificate and source-IP contract

Use the existing `verify_client_cert` on the URL-decoded
`attributes.source.certificate`. Envoy owns TLS proof of possession. The
service trusts the configured Envoy caller to report the observed certificate,
HTTP authority and downstream source address. Keep the gRPC service internal
and restrict callers to the trusted proxy boundary: `vmubtkube-a` now enforces
an ingress `NetworkPolicy` allowing port 5000 only from Contour's Envoy and
port 5001 only from Vikunja (with gRPC client-certificate authentication
tracked separately in [SECURITY.md](../../../SECURITY.md) Finding #2).
`source_ip` matching relies on `envoy-lb` preserving client IPs
(`externalTrafficPolicy: Local`); recheck if a SNAT or proxy hop enters the
ingress path. An arbitrary submitted PEM alone cannot establish possession of
its private key.

Read the verified leaf directly for authorization. The existing
[identity parser](../../../envoy_authz/identity.py) intentionally drops bad
attributes for logging. That behavior must never erase a matching restriction.
Use the issuing contract in `homelab-pki/tofu/locals.tf` and `devices.tf`.
This covers both human users (`nick`, `kara`) and service certificates
(`sleep-worker`, `blackbox-exporter`), which omit `surname`, `given_name`, and
`email` while still carrying a valid `uid`, `organization`, and single
`<device>.ha.apps.somemissing.info` DNS SAN.

| Selector | Source and matching behavior |
|---|---|
| `uid` | Exactly one subject USER_ID. Case-sensitive, 1–256 ASCII letters, digits, dots, underscores or hyphens. Also the existing federation subject. |
| `device` | The one DNS SAN must be a single DNS label followed by `.` and `DEVICE_DOMAIN`. Lowercase the DNS name and expose the short label. Require a `uid` or `group` in the same rule. |
| `common_name` | Optional, exact subject CN. The PKI can override it independently of the device SAN. |
| `organization` | Optional, exact subject O. |
| `organizational_unit` | All subject OUs. A match on any one succeeds. |
| `sha256` | SHA-256 of the DER leaf, exactly 64 lowercase hexadecimal digits. A renewed leaf has a different fingerprint. |
| `group` | Names of policy groups containing this UID. Group changes take effect with a policy rollout. |

Subject selector literals use the version 1 compiler's restricted alphabet
of ASCII letters, digits, spaces, dots, underscores and hyphens, with no
outer whitespace and at most 256 characters. More specific formats above
take precedence. No arbitrary OID lookup, display names, emails, HTTP
headers or environment interpolation are available to a rule.

Absent optional facts become empty sets and match neither permits nor
forbids. Require an attribute in a permit when its absence should block
access. Reject ambiguous scalar fields, malformed subject values, missing
UID, and missing, extra or out-of-domain DNS SANs. A supplied certificate
that fails verification or extraction receives a denial even on a public
path. This tightens the current Frigate exception. Only an absent certificate
produces an anonymous request.

## Request and response flow

The policy maps each HTTPProxy FQDN to one entry in the top-level `hosts`
mapping. Existing proxies using this extension need no changes. All routes on
a host share its policy. The hostname is the Cedar resource ID and the
telemetry identity; the raw authority is not recorded a second time.

When `POLICY_DIR` activates Cedar mode:

1. Read only `attributes.request.http.host` for host selection.
   Normalize ASCII DNS case and remove an optional decimal port in 1–65535.
   Look up the hostname in the index of unique policy hosts built at startup.
   Missing, unknown or malformed authorities deny. Ignore context extensions,
   application headers and forwarded hosts. Parse
   `attributes.source.address.socket_address.address` with
   `ipaddress.ip_address`; when valid, pass it into Cedar context as
   `{"__extn": {"fn": "ip", "arg": "<canonical-ip>"}}`, and omit `source_ip`
   otherwise.
2. Verify the certificate and construct the facts above. Without a certificate,
   set `verified` to false and every identity set to empty. This includes group
   membership even if someone creates a user called `anonymous`.
3. Run one Cedar decision with the UID or anonymous principal, action
   `access`, hostname resource and context containing verified state, raw
   path, optional `source_ip?: ipaddr` and fact sets. The compiler adds the
   resource check to every rule, a verified check to every rule with `match`,
   and `context has source_ip && (...)` to every rule with `source_ip`. Rule
   IDs identify the generated policies. Check the generated policy against the
   service-owned Cedar schema before accepting the snapshot.
4. Return gRPC `PERMISSION_DENIED` and HTTP 403 for no matching permit, any
   matching forbid, a Cedar exception or any evaluation diagnostic error,
   even if the evaluator also returned allow. Include no upstream credentials.
5. After an allow, dispatch the configured plugin through one typed
   post-permit hook. A plugin cannot grant access or silently degrade to a
   different one. The hook receives a small typed request context (request,
   config, headers, raw path, verified certificate and best-effort identity)
   and returns an Envoy `CheckResponse`. Denied requests, including requests
   with an invalid certificate, skip the hook. Anonymous requests reach it
   only after a public permit on a plugin that accepts anonymous requests.
   The static registry defines the supported plugin names and which plugins
   require a certificate. An unexpected plugin exception fails closed
   as a denial, while deliberate downstream 401/503 responses and direct
   Envoy responses (browser bootstrap, app OAuth redirects and JSON) pass
   through unchanged.

| Plugin | Behavior after allow | Required startup check |
|---|---|---|
| `passthrough` (default) | Return an empty OK response that preserves the client's credentials and adds no authorization headers. | Requires no binding. Selected when omitted or named explicitly. |
| `frigate_proxy` | Inject `X-Proxy-Secret` with `append_action=OVERWRITE_IF_EXISTS_OR_ADD` and `append` unset, including on allowed public metrics. | Host must equal the independently configured `FRIGATE_PROXY_HOST`. |
| `vikunja` | Run the existing OAuth, browser bootstrap, callback and bearer logic. Inject `Authorization` with `append_action=OVERWRITE_IF_EXISTS_OR_ADD` and `append` unset; emit `Cache-Control: no-store` on `/oauth/authorize` redirects and token/error JSON responses; preserve downstream 401 and 503 handling. | Federation must initialize and its provider must claim this host. Rejects public rules. |

The hostname does not select a secret by name. Credentials remain in
the existing secret configuration. Host checks that protect a credential
destination can reject configuration but cannot permit a request. Path
checks for the OAuth protocol run only inside the permitted handler.

## Loading, packaging and operations

During Stage 1 (opt-in rollout), `POLICY_DIR` defaults to unset (`None`). When
unset, the service logs that policy enforcement stays off and runs the legacy
certificate + RFC1918 Frigate metrics + Vikunja gate. When an operator sets
`POLICY_DIR` (and unconditionally after Stage 3 cleanup, when it defaults to
`/etc/envoy-authz/policy.d`), the service reads that flat directory and fails
startup on an empty string or any load error. `DEVICE_DOMAIN` defaults to
`ha.apps.somemissing.info`. Resolve the Kubernetes `..data` generation once
when present. Otherwise read the directory directly. Read visible `.yaml` and
`.yml` files in filename order and ignore hidden metadata. Order is for
repeatability only.

Reject unreadable or unexpected visible entries, duplicate YAML keys,
aliases, merges, multi-document streams, unknown fields, invalid values,
duplicate definitions, unresolved groups, unknown plugins, invalid plugin
bindings and snapshots without hosts. A startup error prevents the new process
from serving. No partial load, live file watcher or request-time file I/O.
The gRPC workers share one immutable compiled snapshot.

The project manages dependencies with `uv` (`pyproject.toml` and `uv.lock`).
CI compiles the vendored Envoy protos with `uv run --no-sync python -I
scripts/gen_protos.py` before the test and image steps. The hardened runtime image installs only prebuilt wheels with
`uv sync --locked --no-dev --no-build` into a root-owned read-only `/opt/venv`,
pins the Python base image and `grpc_health_probe` by digest, runs as non-root
`USER app` (UID 1000) under `readOnlyRootFilesystem: true`, and excludes
`examples/` and `tls/` in `.dockerignore` so no sample grants enter the image.
Because `--no-build` requires a prebuilt wheel for every target architecture,
verify `cedarpy` wheel availability before changing Python versions or CPU
architectures (`cedarpy==4.12.2` provides `cp315-manylinux_2_17_x86_64`, with
no `cp315` `aarch64` wheel).

The real Deployment is `vmubtkube-a/python-envoy-authz.yaml`. This
repository's `k8s.yaml` is an example. Project two or more required, immutable,
versioned ConfigMaps in `projectcontour` into one read-only directory with
`defaultMode: 0444` so non-root UID 1000 can read them cleanly under
`readOnlyRootFilesystem: true`. For example, these two sources can supply the
three files above.

```yaml
volumeMounts:
  - name: policy
    mountPath: /etc/envoy-authz/policy.d
    readOnly: true
volumes:
  - name: policy
    projected:
      defaultMode: 0444
      sources:
        - configMap:
            name: authz-groups-v1
            optional: false
            items:
              - {key: groups.yaml, path: 10-groups.yaml}
        - configMap:
            name: authz-apps-v1
            optional: false
            items:
              - {key: cameras.yaml, path: 20-cameras.yaml}
              - {key: tools.yaml, path: 30-tools.yaml}
```

The container owns `volumeMounts` and the Pod spec owns `volumes`. The
deployment preflight must check unique projected paths **before** mounting,
since the running service only sees the resulting files. It reconstructs
the projection, runs the same loader, then compares the set of policy hosts to
all protected HTTPProxies in the target revision. Reject missing keys, optional
sources, disabled route or virtual host authorization, fail-open configuration,
and missing `clientValidation.caSecret` or `clientValidation.crlSecret` (as
well as missing `HA_CRL` on the Deployment). Treat edits to policy, HTTPProxy
bindings and the Deployment as equally privileged changes.

Log a stable digest of sorted filenames and file contents with the known
policy hosts at startup. The local validator returns the same digest.
Record the access result, the normalized hostname, the sanitized path
(query string stripped and length capped at 256 characters via `_sanitize_path`,
matching INFO logs), and whether access was anonymous in the existing Check
span. Keep those fields separate from the federation outcome. Never log
certificate bodies, tokens, proxy secrets or full request context for policy
debugging.

## Migration and rollback

1. **Inventory the target GitOps revision.** `vmubtkube-a` `main` currently
   protects eight HTTPProxies: Home Assistant (`ha.apps.somemissing.info`),
   Frigate (`frigate.apps.somemissing.info`), Vikunja
   (`vikunja.apps.somemissing.info`), Paseo (`paseo.apps.somemissing.info`),
   Papra (`papra.apps.somemissing.info`, in its separate Argo application),
   SnappyMail (`mail.apps.somemissing.info`), Selfoss (`rss.nickv.me`), and
   Sleep Analyzer (`sleep-analyzer/proxy.sleep-analyzer.yaml`,
   `sleep.apps.somemissing.info`, passthrough).
   Verify the protected set again before deployment.
2. **Review real grants per policy host with the owner.** Account for both
   human users (`nick`, `kara`) and the service certificates in
   `homelab-pki/tofu/locals.tf`: scope `sleep-worker` to
   `ha.apps.somemissing.info` only and `blackbox-exporter` to `rss.nickv.me`
   only so enforcement closes [SECURITY.md](../../../SECURITY.md) Finding #4
   without breaking `sleep-analyzer` or blackbox probes. Restrict Frigate's
   public `/api/metrics` rule to RFC1918 IPv4 CIDRs (`10.0.0.0/8`,
   `172.16.0.0/12`, `192.168.0.0/16`) to preserve PR #82. Verify what each
   upstream grants after admission (the Frigate HTTPProxy sets admin identity
   headers). The synthetic examples above confer no production permissions.
3. **Stage 1 — Roll out opt-in Cedar support in `python-envoy-authz`.** Merge
   the opt-in implementation (`POLICY_DIR` unset by default) to `main`.
   Woodpecker pushes `:latest`, Renovate opens the digest bump in
   `vmubtkube-a`, Mergify merges it automatically, and Argo CD rolls out the
   new image with zero behavioral change.
4. **Stage 2 — Activate reviewed policies in `vmubtkube-a`.** Once the Stage 1
   image runs on both replicas, merge `python-envoy-authz-policies.yaml`
   (populated with the reviewed grants, never closed `rules: []`) and the
   `python-envoy-authz.yaml` changes (`POLICY_DIR`, `DEVICE_DOMAIN`,
   `FRIGATE_PROXY_HOST`, `VIKUNJA_HOST`, projected policy volume mount) after
   passing `scripts/check_policy_mount.py` and `.ci/validate.sh`. Keep existing
   hardening intact (`securityContext`, `HA_CRL`, `PYTHONDONTWRITEBYTECODE`,
   `/tmp`, `NetworkPolicy`, `timeoutPolicy.response: 15s`, and HTTPProxy
   `crlSecret`). For later policy updates, create new immutable ConfigMap
   names, keep the previous revision, confirm the expected digest on every
   serving replica and drain old endpoints before treating a restriction as
   effective. Existing WebSockets and issued upstream credentials have
   independent lifetimes.
5. **Rollback.** For a policy regression, restore the previous ConfigMap names
   in `python-envoy-authz.yaml` while keeping Cedar active. For an emergency
   engine rollback during Stage 2, unset `POLICY_DIR` in
   `python-envoy-authz.yaml` (avoiding an image-pin conflict with
   Renovate/Mergify). Unsetting `POLICY_DIR` restores the broad certificate
   gate, so prefer fixing the policy or closing the affected host if reverting
   would expose a restricted app.
6. **Stage 3 — Post-migration cleanup.** After operators verify Stage 2 in
   production and the rollback window closes, merge a follow-up PR in
   `python-envoy-authz` that removes the legacy non-policy gate (`FRIGATE_HOST`,
   procedural `_is_rfc1918_ipv4` bypass, cert-only fallback), makes `POLICY_DIR`
   mandatory (default `/etc/envoy-authz/policy.d`), and updates
   [SECURITY.md](../../../SECURITY.md) Finding #4. Because `vmubtkube-a`
   already sets `POLICY_DIR`, Renovate and Mergify promote the cleanup image
   safely.

The cluster now enforces revocation fail-closed as a separate PKI control:
`python-envoy-authz` PR #81 makes `configure_crl` reject empty, unparseable,
`nextUpdate`-less or expired CRLs at startup, and `vmubtkube-a` PR #1712 wires
`HA_CRL` into the Deployment, delegates `projectcontour/pki-crl`, sets
`crlSecret: projectcontour/pki-crl` on all eight protected HTTPProxies,
regenerates the CRL 72 hours early, and alerts via `PkiCrlRefreshStale`.
Removing a device Secret alone still does not revoke an issued leaf; add its
serial to `local.revoked_serials` in `homelab-pki/tofu/locals.tf`. Issued
Vikunja sessions and API tokens still outlive certificate revocation until
their TTL expires, and a fingerprint `forbid` only blocks the hosts that list
it.

Coordinate merges with in-flight gRPC client-certificate authentication work
(`feat/grpc-client-auth` and `vmubtkube-a`'s `feat/authz-*` branches,
[SECURITY.md](../../../SECURITY.md) Finding #2), which also edits
`envoy_authz/__main__.py`, `envoy_authz/config.py`, and
`vmubtkube-a/python-envoy-authz.yaml`.

## Acceptance criteria

| Exercise | Expected result |
|---|---|
| Two devices share a UID. Reissue one with a new key. | UID grants survive renewal, device restrictions stay scoped, and a fingerprint rule matches only the selected issuance. |
| The same request matches a group permit and a device forbid. Reverse the rules. | Both orders deny. A different owner with the same device label stays unaffected. |
| Request Frigate `/api/metrics` without a cert from RFC1918 IPv4, public IPv4, IPv6, and a missing source address. | RFC1918 IPv4 permits and injects `X-Proxy-Secret` (overwriting any client header); public IPv4, IPv6, and missing source addresses deny. |
| Remove the public rule, then move it to another eligible test host. | Only the configured host, exact path, and matching `source_ip` admit anonymous requests. |
| Test `sleep-worker` and `blackbox-exporter` service certs across all eight hosts. | `sleep-worker` succeeds only on `ha.apps.somemissing.info`; `blackbox-exporter` succeeds only on `rss.nickv.me`; both get 403 on all other hosts. |
| Supply an invalid leaf, a missing UID, an ambiguous DNS SAN or an unknown host. | No access or credential injection. Missing TLS credentials may fail at the handshake on mandatory-mTLS proxies. |
| Omit the application context or supply a conflicting context and header. | Only the normalized hostname selects the policy host. Unknown hosts deny even with a known application name. |
| Send a permitted user's cached bearer from an excluded device to the API, bootstrap and OAuth paths. | All deny before any federation work. Allowed clients keep header overwrite (`append` unset), `Cache-Control: no-store`, and sanitized/truncated logged paths. |
| Start Stage 1 image with `POLICY_DIR` unset, then with `POLICY_DIR=""` or a broken policy directory. | Unset preserves legacy behavior cleanly; empty or invalid `POLICY_DIR` fails startup with no fallback. |
| Change a policy file, break a projected key, duplicate a destination, drop `crlSecret`, or return a Cedar evaluation error. | A valid revision gets a new digest. Bad projections or missing CRL bindings fail preflight, invalid snapshots fail startup, and evaluation errors deny. |
| Configure a new passthrough host and grant one user access. | Only the reviewed policy and HTTPProxy configuration change. No Python host or path branch enters the code. |

The companion implementation plan is `docs/superpowers/plans/2026-12-16-cedar-policy-drop-ins.md`.
The access matrix is a deployment decision. This design grants no particular
household user or device access.
