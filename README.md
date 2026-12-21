# python-envoy-authz

An Envoy **external authorization** (ext_authz) gRPC service for a home
infrastructure. It does two things:

1. **mTLS + Frigate proxy secret** — verifies the client certificate against a
   configured HA CA (+ CRL), requires the `clientAuth` EKU, and on the Frigate
   path injects a trusted `X-Proxy-Secret` header upstream.
2. **mTLS → OAuth2 federation** (opt-in) — for a request host claimed by a
   configured provider, derives a stable subject from the client cert,
   obtains/reuses an OAuth2 session with that downstream backend (Vikunja), and
   injects `Authorization: Bearer …` upstream. It also runs a small OAuth2/OIDC
   Provider (OP) so Vikunja can redeem the federation auth code. Any other
   allowed host passes through with no header added.

See **[docs/federation.md](docs/federation.md)** for the full topology, the
`get_bearer` decision ladder, the OP endpoints, the deny policy, and the
`providers.yaml` schema.

Setting `POLICY_DIR` also switches the service to a compiled Cedar policy gate
that runs before any of the above (see [Policy](#policy) below). During Stage 1
this is opt-in: unset, the service keeps the legacy certificate gate exactly as
it was.

## Policy

Setting `POLICY_DIR` compiles the `.yaml` and `.yml` files in that directory
into one Cedar policy set at startup and gates every request with it. **Access
defaults to denied**: a verified certificate alone grants nothing, a matching
`forbid` overrides all permits, and an unknown host, invalid certificate, or
Cedar evaluation error returns HTTP 403. Only a permit can trigger the host's
configured `plugin`; a plugin exception also fails closed.

`POLICY_DIR` is opt-in during Stage 1. Unset, the service keeps its legacy
behavior: the certificate gate, the RFC1918-restricted anonymous Frigate
`/api/metrics` exemption, and the Vikunja federation allowlist. Once set,
enforcement is strict with no fallback — a missing, empty, or invalid policy
directory fails startup. Stage 3 makes `/etc/envoy-authz/policy.d` the
mandatory default.

Under `hosts`, use canonical lowercase DNS hostnames as keys; each hostname is
also the Cedar resource ID and owns its entire rules list. Use `rules: []` to
close a host. Duplicate keys, hosts, group names, and rule IDs fail startup.
Each host selects one built-in `plugin`; omitting `plugin` defaults to
`passthrough`, and unknown plugin names fail startup.

| Plugin | On permit |
| --- | --- |
| `passthrough` (default) | Preserve the client's credentials and add no headers. |
| `frigate_proxy` | Inject `X-Proxy-Secret` upstream. `FRIGATE_PROXY_HOST` must name this host at startup; it limits the credential's destination and never authorizes a request. |
| `vikunja` | Run [OAuth2 federation](docs/federation.md). Requires a provider bound to the host. |

Every selector in a rule must match, and any listed value within one selector
suffices. Each supplied certificate must present exactly one subject USER_ID
and one DNS SAN of the form `<label>.<DEVICE_DOMAIN>` (default
`ha.apps.somemissing.info`).

| Selector | Value |
| --- | --- |
| `uid` | Case-sensitive subject USER_ID |
| `group` | Group containing that UID; groups are defined under `groups` and can span files |
| `device` | Lowercase DNS SAN label, paired with `uid` or `group` in the same rule |
| `common_name`, `organization`, `organizational_unit` | Exact CN, O, or any OU |
| `sha256` | Lowercase hex digest of the DER leaf; renewal changes it |
| `source_ip` | IPv4/IPv6 addresses or strict CIDRs, matched through Cedar's `ipaddr` extension |

A public rule such as `{id: scrape, effect: permit, public: true,
path: /api/metrics}` admits anonymous requests. The exact raw path must match:
a trailing slash or query string prevents the match, all HTTP methods qualify,
and invalid supplied certificates still deny. Public rules cannot be used with
`vikunja`. Give `source_ip` a list such as `[10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16]`; Cedar keeps IPv4 and IPv6 disjoint, and a missing or
malformed source address fails closed.

Preflight a directory before deploying; it prints the policy digest and sorted
hostnames, and the startup log reports the same digest:

```bash
uv run python -m envoy_authz.policy ./examples/policy.d
# For the companion deployment repository
uv run python -m scripts.check_policy_mount /path/to/vmubtkube-a
```

[examples/policy.d](examples/policy.d/tasks.yaml) backs the live Compose stack
in [docs/federation.md](docs/federation.md). For Kubernetes, project versioned
immutable ConfigMaps into one read-only directory (see [k8s.yaml](k8s.yaml))
and compare the preflight digest with the startup log on every replica after
rollout.

## Run

```bash
uv sync
uv run python scripts/gen_protos.py  # Envoy API modules, see below
# Required env: FRIGATE_X_PROXY_SECRET, HA_CA_CERTIFICATE
# Federation is OPT-IN: also set IDP_ISSUER, SECRET_KEY and PROVIDERS_FILE to
# enable it (with any of them unset the service runs the mTLS + Frigate gate
# only). See docs/federation.md for the full list, incl. OP_KEY_PATH.
# Also required: TLS cert+key at TLS_CERT_PATH/TLS_KEY_PATH (the gRPC + OP HTTPS
# servers will not start without them; defaults /var/lib/tls/tls.{crt,key}).
uv run python -m envoy_authz
```

The service serves ext_authz gRPC on `GRPC_PORT` (default 5000, mTLS) and the
OP HTTPS endpoints on `HTTP_PORT` (default 5001).

## Test

```bash
uv run pytest                       # unit + in-process federation tests
uv run pytest tests/integration -v  # real-TLS gRPC suite (+ 1 skipped live test)
```

The live Vikunja integration test is skipped unless `RUN_INTEGRATION=1`; bring
up the stack with `docker compose -f docker-compose.vikunja.yml up -d --build`
(see docs/federation.md).

## Envoy API protos

The Envoy ext_authz `.proto` sources are vendored into `proto/` by
[vendir](https://carvel.dev/vendir/) from the refs in `vendir.yml`, with the
resolved commits in `vendir.lock.yml`. `scripts/gen_protos.py` compiles the
files the service imports, and their imports, into the git-ignored `envoy/`,
`udpa/`, `xds/` and `validate/` packages at the repository root; CI and the
image build run it, and you run it after `uv sync` or a proto change.

Renovate's vendir manager bumps the refs and runs `vendir sync` in the same
PR. To change a ref by hand, edit `vendir.yml`, run `vendir sync`, and commit
`vendir.yml`, `vendir.lock.yml` and `proto/` together. If a new upstream
version imports a file from a directory that `vendir.yml` does not include,
`gen_protos.py` fails; add the directory to `includePaths`.

## Configuration

All configuration is environment-driven (`pydantic-settings`); secrets are
`SecretStr`. `POLICY_DIR` (opt-in during Stage 1), `DEVICE_DOMAIN` (default
`ha.apps.somemissing.info`), and `FRIGATE_PROXY_HOST` join the existing
variables; see [Policy](#policy) for their exact contract. The full variable
table and the downstream-provider schema live in
[docs/federation.md](docs/federation.md).
