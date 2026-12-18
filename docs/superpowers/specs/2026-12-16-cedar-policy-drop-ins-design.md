# Application access from client certificates and Cedar policies

Date: 2026-12-16

Status: Proposed for review

## Decision

Every request that passes through this Envoy `ext_authz` service needs an explicit
Cedar permit for the policy host selected by hostname. Administrators write
versioned YAML files in `/etc/envoy-authz/policy.d`. The service loads them
once at startup and evaluates them in process. A matching forbid wins over
every permit, regardless of file or rule order.

The test for this design is simple. An operator can remove the public Frigate
metrics rule, roll out a new policy revision and get a 403 for the same
anonymous request. Neither the Python image nor the HTTPProxy needs to change.
An operator can also restrict one device without changing its owner's other
devices, reissuing a certificate or creating a second Vikunja account.

## What changes

Today, [AuthorizationService.Check](../../../envoy_authz/grpc_service.py)
grants access on a verified certificate or a hardcoded Frigate host and path.
It then uses the host to select secret injection or federation. The new design
separates three responsibilities.

| Responsibility | Inputs | Result |
|---|---|---|
| Authentication | The leaf certificate Envoy observed, the configured CA, clientAuth EKU and any configured CRL | Verified facts, no certificate, or a failure |
| Authorization | HTTP authority and raw path, verified facts and policy snapshot | Deny, or permit for one policy host |
| Response plugin | The permitted host's configured plugin and existing backend configuration | Passthrough, Frigate header injection or Vikunja protocol handling |

Only the middle step can grant access. A failure at any step can stop the
request. No credential, cached session, OAuth callback or unclaimed provider
host provides an alternate route around policy. The service has no fallback
to the old certificate-only gate.

### Why structured YAML and Cedar

The Casbin sketch expressed simple grants compactly, but required a custom
matcher to combine user, device and fingerprint identities. Native Cedar
lets authors express more conditions, at the cost of exposing a second
language inside YAML. Version 1 uses a small set of typed selectors and
compiles them to Cedar. This keeps the review surface small and gives every
policy host the same precedence and error semantics. The cost is a compiler
to maintain and a native Python dependency to test in the deployment image.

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
Bob's device named `tablet` still can. Alice's desktop needs the right
organization for Paseo, and the excluded leaf fails even on that desktop.
Adding a separate UID-only permit would extend access to Alice's other devices.
Put conditions that must hold together in **one rule**.

### Version 1 contract

- Each file contains one YAML mapping with integer `version: 1` and at least
  one group or policy host. Groups map names to nonempty lists of UIDs.
  Membership is direct. A group may be referenced across files.
- The top-level `hosts` mapping keys are canonical lowercase DNS hostnames,
  stored once and used for lookup and as the Cedar resource ID. Each host has
  an optional `plugin` and its complete `rules` list. Omitting `plugin`
  defaults to `passthrough`. Naming it explicitly is also valid.
  Unknown plugin names and the unreleased `response` field are rejected.
  An empty `rules` list closes the host. Omitting the list is an error. A
  second file cannot extend or replace that host. Keeping permits and forbids
  together prevents a missing deny file from silently widening a host's grants.
- Group names and rule IDs use `[a-z][a-z0-9_-]{0,62}`.
  Hosts, group names and rule IDs must each be unique
  within their respective namespace across the snapshot.
- Each rule has an `id` and an `effect` of `permit` or `forbid`. An authenticated
  rule requires a nonempty `match`. Each selector takes a nonempty list of
  strings. A selector matches when any listed value equals any corresponding
  fact. All selectors and any path constraint must match.
- An optional `path` matches the exact raw Envoy HTTP path, including any
  query string. Policy paths start with `/` and contain only ASCII letters,
  digits, dots, underscores, hyphens and slashes. Thus `/api/metrics?x=1`
  and `/api/metrics/` do not match `/api/metrics`. There is no decoding,
  prefix matching, query stripping or method filtering.
- A public rule requires `public: true`, `effect: permit`, an exact path and
  no identity selectors. It can match absent or verified credentials. A
  matching authenticated forbid still wins. A person who can omit their
  certificate can still use a public endpoint anonymously. Reserve public
  rules for endpoints intended for everyone. Federation disallows public rules.

## Certificate contract

Use the existing `verify_client_cert` on the URL-decoded
`attributes.source.certificate`. Envoy owns TLS proof of possession. The
service trusts the configured Envoy caller to report the observed certificate
and HTTP authority. Keep the gRPC service internal and restrict callers to the
trusted proxy boundary. An arbitrary submitted PEM alone cannot establish
possession of its private key.

Read the verified leaf directly for authorization. The existing
[identity parser](../../../envoy_authz/identity.py) intentionally drops bad
attributes for logging. That behavior must never erase a matching restriction.
Use the issuing contract in `homelab-pki/tofu/locals.tf` and `devices.tf`.

| Selector | Source and matching behavior |
|---|---|
| `uid` | Exactly one subject USER_ID. Case-sensitive, 1–256 ASCII letters, digits, dots, underscores or hyphens. Also the existing federation subject. |
| `device` | The one DNS SAN must be a single DNS label followed by `.` and `DEVICE_DOMAIN`. Lowercase the DNS name and expose the short label. Require a `uid` or `group` in the same rule. |
| `common_name` | Optional, exact subject CN. The PKI can override it independently of the device SAN. |
| `organization` | Optional, exact subject O. |
| `organizational_unit` | All subject OUs. A match on any one is sufficient. |
| `sha256` | SHA-256 of the DER leaf, exactly 64 lowercase hexadecimal digits. A renewed leaf has a different fingerprint. |
| `group` | Names of policy groups containing this UID. Group changes take effect with a policy rollout. |

Subject selector literals use the version 1 compiler's restricted alphabet
of ASCII letters, digits, spaces, dots, underscores and hyphens, with no
outer whitespace and a maximum length of 256. More specific formats above
take precedence. No arbitrary OID lookup, display names, emails, HTTP
headers or environment interpolation are available to a rule.

Absent optional facts become empty sets and match neither permits nor
forbids. Require an attribute in a permit when its absence should block
access. Reject ambiguous scalar fields, malformed subject values, missing
UID, and missing, multiple or out-of-domain DNS SANs. A supplied certificate
that fails verification or extraction receives a denial even on a public
path. This tightens the current Frigate exception. Only an absent certificate
produces an anonymous request.

## Request and response flow

The policy maps each HTTPProxy FQDN to one entry in the top-level `hosts`
mapping. Existing proxies using this extension need no changes. All routes on
a host share its policy. The hostname is the Cedar resource ID and the
telemetry identity; the raw authority is not recorded a second time.

1. Read only `attributes.request.http.host` for host selection.
   Normalize ASCII DNS case and remove an optional decimal port in 1–65535.
   Look up the hostname in the index of unique policy hosts built at startup.
   Missing, unknown or malformed authorities deny. Ignore context extensions,
   application headers and forwarded hosts.
2. Verify the certificate and construct the facts above. Without a certificate,
   set `verified` to false and every identity set to empty. This includes group
   membership even if someone creates a user called `anonymous`.
3. Evaluate one Cedar request with the UID or anonymous principal, action
   `access`, hostname resource and context containing verified state, raw
   path and fact sets. The compiler adds the resource check to every rule and
   a verified check to every authenticated rule. Rule IDs identify the
   generated policies. Validate generated policy against the service-owned
   Cedar schema before accepting the snapshot.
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
| `passthrough` (default) | Return an empty OK response that preserves the client's credentials and adds no authorization headers. | No binding is required. Selected when omitted or named explicitly. |
| `frigate_proxy` | Inject the existing `X-Proxy-Secret`, including on allowed public metrics. | Host must equal the independently configured `FRIGATE_PROXY_HOST`. |
| `vikunja` | Run the existing OAuth, browser bootstrap, callback and bearer logic. Preserve downstream 401 and 503 handling. | Federation is initialized and its provider claims this host. Public rules are rejected. |

The hostname does not select a secret by name. Credentials remain in
the existing secret configuration. Host checks that protect a credential
destination can reject configuration but cannot permit a request. Path
checks for the OAuth protocol run only inside the authorized handler.

## Loading, packaging and operations

The service reads the flat `POLICY_DIR` directory, defaulting to
`/etc/envoy-authz/policy.d`. `DEVICE_DOMAIN` defaults to
`ha.apps.somemissing.info`. Resolve the Kubernetes `..data` generation
once when present. Otherwise read the directory directly. Read visible
`.yaml` and `.yml` files in filename order and ignore hidden metadata.
Order is for repeatability only.

Reject unreadable or unexpected visible entries, duplicate YAML keys,
aliases, merges, multiple documents, unknown fields, invalid values,
duplicate definitions, unresolved groups, unknown plugins, invalid plugin
bindings and snapshots without hosts. A startup error prevents the new process
from serving. No partial load, live file watcher or request-time file I/O.
The gRPC workers share one immutable compiled snapshot.

The real Deployment is `vmubtkube-a/python-envoy-authz.yaml`. This
repository's `k8s.yaml` is an example. Project multiple required, immutable,
versioned ConfigMaps in `projectcontour` into one read-only directory.
For example, these two sources can supply the three files above.

```yaml
volumeMounts:
  - name: policy
    mountPath: /etc/envoy-authz/policy.d
    readOnly: true
volumes:
  - name: policy
    projected:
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
the projection, runs the same loader, then compares the set of policy hosts to all
protected HTTPProxies in the target revision. Reject missing keys, optional
sources, disabled route or virtual host authorization and fail-open configuration.
Treat edits to policy, HTTPProxy bindings and the Deployment as equally
privileged changes.

Log a stable digest of sorted filenames and file contents with the known
policy hosts at startup. The local validator returns the same digest.
Record the access result, the normalized hostname and whether access was
anonymous in the existing Check span. Keep those fields separate from the
subsequent federation outcome. Never log certificate bodies, tokens,
proxy secrets or full request context for policy debugging.

## Migration and rollback

1. Inventory the target GitOps revision. The inspected checkout includes
   Home Assistant, Frigate, Vikunja, Paseo, Papra, SnappyMail and Selfoss.
   Verify the protected hostnames again before deployment, including
   Papra's separate Argo application.
2. Review real grants per policy host with the owner. Include clients with
   older certificate formats and verify what each upstream grants after
   admission. The current Frigate proxy sets admin identity headers.
   The synthetic examples above confer no production permissions.
3. Stage the required ConfigMaps and projected volume with the previous
   image still pinned. Keep existing TLS requirements, Vikunja request
   body forwarding and timeouts. Verify the hostnames and the projected
   policy offline before switching images.
4. Promote the enforcing image. For policy updates, change ConfigMap names
   in the Pod template and retain the previous revision. Confirm the
   expected digest on every serving replica and drain old endpoints before
   treating a restriction as effective. Existing WebSockets and issued
   upstream credentials have independent lifetimes.
5. Roll back policy by restoring the previous ConfigMap references on the
   enforcing image. Returning to the previous image on first activation
   restores the broad certificate gate. If that would expose an app,
   close the affected route or correct the policy instead.

Revocation remains a separate PKI operation. The inspected Deployment has
`HA_CRL` commented out and the existing verifier skips expired CRLs on
startup. Removing a device Secret does not invalidate a distributed leaf.
A fingerprint forbid only protects the apps that include it. Verify CRL
freshness, propagation and revoked-leaf denial on each replica before
depending on revocation. Changing CRL availability semantics is out of scope.

## Acceptance criteria

| Exercise | Expected result |
|---|---|
| Two devices share a UID. Reissue one with a new key. | UID grants survive renewal, device restrictions stay scoped, and a fingerprint rule matches only the selected issuance. |
| The same request matches a group permit and a device forbid. Reverse the rules. | Both orders deny. A different owner with the same device label is unaffected. |
| Remove the public rule, then move it to another eligible test host. | Only the configured host and exact path admit anonymous requests. Allowed Frigate metrics still receive the secret. |
| Supply an invalid leaf, a missing UID, an ambiguous DNS SAN or an unknown host. | No access or credential injection. Missing TLS credentials may fail at the handshake on mandatory-mTLS proxies. |
| Omit the application context or supply a conflicting context and header. | Only the normalized hostname selects the policy host. Unknown hosts deny even with a known application name. |
| Send an authorized user's cached bearer from an excluded device to the API, bootstrap and OAuth paths. | All deny before any federation work. Allowed clients retain the existing flows. |
| Change a policy file, break a projected key, duplicate a destination or return an evaluation error. | A valid revision gets a new digest. Bad projections fail preflight, invalid snapshots fail startup and evaluation errors deny. |
| Configure a new passthrough host and grant one user access. | Only the reviewed policy and HTTPProxy configuration change. No Python host or path branch is added. |

The companion implementation plan is `docs/superpowers/plans/2026-12-16-cedar-policy-drop-ins.md`.
The access matrix is a deployment decision. This design does not authorize
any particular household user or device.
