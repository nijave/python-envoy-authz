# python-envoy-authz

This Envoy external authorization service checks each request against a Cedar
policy compiled from YAML. The request hostname selects the rules.
Envoy handles the TLS handshake and forwards any client certificate.
The service verifies that certificate against the configured CA, clientAuth
EKU and any configured CRL before evaluating policy.

**Access defaults to denied.** A verified certificate alone grants nothing.
A matching forbid overrides all permits. A missing, malformed or unknown host,
invalid certificate or evaluation error returns HTTP 403. Only a permit can
trigger the host's configured plugin.

Each host may select one built-in `plugin`. Omitting `plugin` defaults to
`passthrough`. Naming it explicitly is also valid. Unknown plugin names and the
unreleased `response` field are rejected at startup. Plugins run only after a
Cedar permit and cannot grant access. A plugin exception fails closed as a
denial.

| Plugin | On permit |
| --- | --- |
| `passthrough` (default) | Preserve the client's credentials and add no headers. |
| `frigate_proxy` | Inject `X-Proxy-Secret` upstream. The host must match `FRIGATE_PROXY_HOST` at startup. |
| `vikunja` | Run [OAuth2 federation](docs/federation.md), including browser and app login. Requires a configured provider bound to the host. |

## Policy

Mount a directory of `.yaml` or `.yml` files at `POLICY_DIR` (default
`/etc/envoy-authz/policy.d`). The service validates the complete directory at
startup. Missing or invalid policy stops startup. Restart to load changes.

For example, these two files give a group access to one protected host
while excluding one member's tablet.

**10-groups.yaml**

```yaml
version: 1
groups:
  family: [alice, bob]
```

**20-notes.yaml**

```yaml
version: 1
hosts:
  notes.example.test:
    rules:
      - id: family-notes
        effect: permit
        match: {group: [family]}
      - id: shared-tablet
        effect: forbid
        match: {uid: [alice], device: [tablet]}
```

Under `hosts`, use canonical lowercase DNS hostnames as keys. Each hostname
is also the Cedar resource ID. Each host owns its entire rules
list. Use `rules: []` to close a host. Duplicate keys, hosts, group names and
rule IDs fail startup. Groups contain UIDs and can be referenced across files.

Every selector in a rule must match. Any listed value within one selector
suffices. Each supplied certificate must have exactly one subject USER_ID and
one DNS SAN of the form `<label>.<DEVICE_DOMAIN>`. The default domain is
`ha.apps.somemissing.info`.

| Selector | Value |
| --- | --- |
| `uid` | Case-sensitive subject USER_ID |
| `group` | Group containing that UID |
| `device` | Lowercase DNS SAN label, paired with `uid` or `group` in the same rule |
| `common_name`, `organization`, `organizational_unit` | Exact CN, O or any OU |
| `sha256` | Lowercase hex digest of the DER leaf. Renewal changes this value. |

To permit anonymous requests, use a rule such as
`{id: scrape, effect: permit, public: true, path: /api/metrics}` without
selectors. The exact raw path must match. A trailing slash or query string
prevents this match. All HTTP methods qualify. Invalid supplied certificates
still deny. Public rules cannot be used with `vikunja`.

See the [policy specification](docs/superpowers/specs/2026-12-16-cedar-policy-drop-ins-design.md)
for valid names and selector formats.

## Contour and Kubernetes

For a service already protected by this authorization extension, add a policy
entry under `hosts` that matches the HTTPProxy's `spec.virtualhost.fqdn`.
All routes on that hostname share the policy. Traces use the normalized
hostname in `authz.host`.

For a new HTTPProxy, keep TLS client validation and point its virtual host
at the extension. The relevant fragment for the notes example is

```yaml
spec:
  virtualhost:
    fqdn: notes.example.test
    authorization:
      extensionRef: {name: python-envoy-authz, namespace: projectcontour}
```

The service looks up Envoy's `attributes.request.http.host` after normalizing
ASCII case and removing a valid optional port. It ignores application context
and forwarded headers. Restrict the gRPC listener to trusted Envoy callers.
Envoy handles proof of possession of the client key and reports the request
authority.

[k8s.yaml](k8s.yaml) is an example. For production, project versioned immutable
ConfigMaps into one read-only directory. Give each key a unique filename, make
all sources required and retain the last revision for rollback. Validate the
projection and protected hostnames before changing the image. Compare the
preflight digest with the startup log on **every** replica after rollout.

```bash
poetry install
poetry run python -m envoy_authz.policy ./examples/policy.d
# For the companion deployment repository
poetry run python -m scripts.check_policy_mount /path/to/vmubtkube-a
```

## Run and test

Set `HA_CA_CERTIFICATE` to the client CA PEM and supply `FRIGATE_X_PROXY_SECRET`.
Mount the policy directory and the server TLS files at `/var/lib/tls/tls.crt`
and `/var/lib/tls/tls.key`. The service listens on gRPC port 5000 and HTTPS
port 5001. To enable federation, set `IDP_ISSUER`, `SECRET_KEY` and
`PROVIDERS_FILE`. See [configuration and the live Vikunja test](docs/federation.md)
for TLS overrides and the Compose setup.

```bash
poetry run python -m envoy_authz
poetry run pytest
```
