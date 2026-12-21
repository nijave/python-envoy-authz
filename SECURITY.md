# Security review — findings and status

Review date: 2026-12-20. Status as of 2026-12-21 02:50 UTC.

Scope: the `python-envoy-authz` application and its deployment in
`nijave/vmubtkube-a` (`python-envoy-authz.yaml`, Contour `HTTPProxy`
client-validation config, Vikunja integration, homelab PKI/CRL wiring, and the
image build and release path).

Status values:

- **Fixed**: the fix is merged and running.
- **Merged**: the fix is merged but not running yet (see Deployment state).
- **In review**: a fix PR is open and not merged.
- **Partial**: the fix PRs cover part of the finding.
- **Open**: no fix PR exists.
- **Accepted**: a known trade-off.
- **Not a vulnerability**: the reported behavior does not occur.

## Deployment state

- The serving pods run image digest `278cc78`, built from the #79 merge
  (`9e40787`) and deployed by `vmubtkube-a` #1777. It includes every
  application change through #103 (#80-#99, #103 and #79).
- `vmubtkube-a` #1635, #1711, #1712, #1713, #1714, #1719, #1724, #1726, #1738,
  #1741, #1771, #1777, #1789 and #1791 are applied (#1732 was superseded by
  #1738). Both serving pods enforce Cedar policy digest `f3493a71...` across
  all 8 protected HTTPProxies.
- The CRL was reissued at 2026-12-21 02:07 UTC after #1789 and #1791 revoked
  four legacy pre-PKI client certificates (`1003`/`1005`/`1006`/`1007`), and is
  valid until 2026-12-28 02:07 UTC. The authz pods restarted on the new CRL.

## Findings

| # | Finding | Severity | Status | PRs / notes |
|---|---------|----------|--------|-------------|
| 1 | Injected `Authorization` and `X-Proxy-Secret` headers were reported to append after a client-supplied header. | — | **Not a vulnerability** | Envoy (v1.40.2 and `main`) applies `OkHttpResponse.headers` through `copyHeaderFieldIntoResponse`, which reads only `append` and ignores `append_action`. With `append` unset the header is overwritten. [#80](https://github.com/nijave/python-envoy-authz/pull/80) adds tests that keep `append` unset. |
| 2 | The ext_authz gRPC server uses TLS without client authentication and trusts the caller's `attributes.source.certificate`, `host` and `source.address`; before #1711 its ClusterIP was reachable from every pod and from the LAN. A direct `Check()` caller can read `X-Proxy-Secret` without a certificate, or get a federated Vikunja bearer with any leaf certificate issued by the homelab HA CA (its public PEM is enough; no private key is needed). | Critical | **Partial** | [#1711](https://github.com/nijave/vmubtkube-a/pull/1711) adds an ingress NetworkPolicy (5000 from Envoy, 5001 from Vikunja). After it was applied on 2026-12-20, a gRPC call from the LAN times out while Envoy's `Check()` calls still arrive. **Open:** client authentication on the gRPC listener. Planned through Istio ambient mode: ztunnel mTLS plus an AuthorizationPolicy that admits only Contour's Envoy identity. A dedicated CA with Contour's `tls.envoy-client-certificate` was tried and dropped ([#96](https://github.com/nijave/python-envoy-authz/pull/96), vmubtkube-a [#1734](https://github.com/nijave/vmubtkube-a/pull/1734)-[#1736](https://github.com/nijave/vmubtkube-a/pull/1736), [#1739](https://github.com/nijave/vmubtkube-a/pull/1739), all closed): Contour presents that certificate to every TLS upstream, and the kube-apiserver answers 401 on the OIDC discovery route when it gets a client certificate it does not trust. `FRIGATE_X_PROXY_SECRET`, which was reachable before the NetworkPolicy, was rotated on 2026-12-20: the authz pods restarted on the new value at 23:34 UTC, and Frigate answers 200 with it and 401 with a wrong value or none. The Istio ambient design is in vmubtkube-a [#1768](https://github.com/nijave/vmubtkube-a/pull/1768). |
| 3 | Certificate revocation was not enforced. `HA_CRL` was commented out, no HTTPProxy set `crlSecret`, and the app skipped an expired or empty CRL. | High | **Fixed** | [#81](https://github.com/nijave/python-envoy-authz/pull/81) makes an empty, unparseable, expired or `nextUpdate`-less CRL stop startup. [#1712](https://github.com/nijave/vmubtkube-a/pull/1712) wires `HA_CRL` and `crlSecret` on all seven HA-mTLS HTTPProxies. An expired CRL now denies every client certificate and stops new authz pods from starting. The pki provider's `early_regenerate` defaulted to zero, so it regenerated only after `nextUpdate` had passed; #1712 sets `early_regenerate = "72h"` and adds the `PkiCrlRefreshStale` alert. Device certificates are valid for 20 years. |
| 4 | Authorization accepts any valid HA client certificate on every mTLS-fronted host, including service certificates (`sleep-worker`, `blackbox-exporter`) whose keys are stored in other namespaces. The Frigate HTTPProxy sets admin identity headers on every allowed request. | High | **Fixed** | Per-application Cedar policies: [#79](https://github.com/nijave/python-envoy-authz/pull/79) and [vmubtkube-a#1635](https://github.com/nijave/vmubtkube-a/pull/1635) run on both replicas and enforce Cedar ACLs across all 8 protected hosts — `sleep-worker` reaches HA only and `blackbox-exporter` reaches `rss.nickv.me` only. [#105](https://github.com/nijave/python-envoy-authz/pull/105) removes the legacy certificate gate and makes `POLICY_DIR` mandatory (default `/etc/envoy-authz/policy.d`). Pre-PKI certificates `1003`/`1005`/`1006`/`1007` are revoked in [vmubtkube-a#1789](https://github.com/nijave/vmubtkube-a/pull/1789) and [#1791](https://github.com/nijave/vmubtkube-a/pull/1791). |
| 5 | Vikunja served plain HTTP on a LAN-routable ClusterIP, which bypassed the mTLS and ext_authz path. | Medium | **Fixed** | [#1713](https://github.com/nijave/vmubtkube-a/pull/1713) removed the external-dns annotation from the Service; the live Service now has no external-dns annotation. [#1726](https://github.com/nijave/vmubtkube-a/pull/1726) adds a NetworkPolicy limiting Vikunja ingress to Envoy and python-envoy-authz on port 3456; the policy is applied, and a direct connection to the ClusterIP from the LAN timed out on 2026-12-20. |
| 6 | The anonymous Frigate `/api/metrics` bypass applied to any source, including internet clients. | Low | **Fixed** | [#82](https://github.com/nijave/python-envoy-authz/pull/82) limits the bypass to RFC1918 IPv4 sources. This relies on `envoy-lb` preserving client IPs (`externalTrafficPolicy: Local`); recheck if the ingress path adds a SNAT or proxy hop. A direct gRPC caller can set any `source.address`; #1711 limits who can make such a call. |
| 7 | The OP endpoints read request bodies of any size before authentication, which risks an out-of-memory restart. FastAPI docs and OpenAPI endpoints were exposed. | Medium | **Fixed** | [#83](https://github.com/nijave/python-envoy-authz/pull/83) disables the docs endpoints, caps OP request bodies at 16 KiB (413), and rejects a malformed `Content-Length` (400). [vmubtkube-a#1724](https://github.com/nijave/vmubtkube-a/pull/1724) raises the ext_authz response timeout to 15 s to match the Vikunja client timeout. Residual: a `Check()` that refreshes, gets a terminal failure and then federates makes two Vikunja calls and can exceed 15 s. |
| 8 | Full request paths, including OAuth `code`/`state` and other query parameters, went to INFO logs and the `authz.path` span attribute. | Low | **Fixed** | [#84](https://github.com/nijave/python-envoy-authz/pull/84) strips query strings and caps the length; [#79](https://github.com/nijave/python-envoy-authz/pull/79) replaces the DEBUG header denylist with an allowlist (`x-request-id`, `content-type`, `accept`), so `:path` and `referer` no longer reach the DEBUG header dump. Residual: Envoy's access log and Envoy tracing still record the full path. **Accepted:** certificate emails and names in INFO logs and on spans. |
| 9 | The container ran as root without a hardened security context, and the image keeps build tooling and unverified downloads. | Medium | **Fixed** | [#85](https://github.com/nijave/python-envoy-authz/pull/85) and [#1714](https://github.com/nijave/vmubtkube-a/pull/1714) are running: UID 1000, a read-only root filesystem and no capabilities. [#92](https://github.com/nijave/python-envoy-authz/pull/92) pins the base and `grpc_health_probe` images by digest, keeps curl, compilers and Poetry out of the runtime image, and makes installed code read-only for the runtime user. [#93](https://github.com/nijave/python-envoy-authz/pull/93) replaces the `curl \| python3` Poetry installer with uv, which is mounted only for the dependency install. [#99](https://github.com/nijave/python-envoy-authz/pull/99) pins the uv build image and the CI step images by digest and makes Renovate pin any new image by digest. [#103](https://github.com/nijave/python-envoy-authz/pull/103) moves `grpcio-tools` and its `protoc` binary out of the runtime image. All of these run in the `278cc78` image. |
| 10 | `.dockerignore` did not exclude `.env`, `.env.*`, `.superpowers/`, `.claude/` or `.coverage`. | Low | **Fixed** | [#86](https://github.com/nijave/python-envoy-authz/pull/86). This affected local builds only, because CI builds from a clean checkout. |
| 11 | A new image digest reaches production without human review. Renovate tracks this image's `latest` digest, Mergify merges Renovate PRs in `vmubtkube-a` after CI passes, and Argo CD syncs automatically. The registry accepts pushes without authentication. | High | **Open** (deferred) | Require authentication to push, exclude this image from automatic merging, or sign images in CI and verify the signature before deploy. Woodpecker requires approval for pull requests from forks on both repositories (checked 2026-12-20). |
| 12 | The authz pod holds Vikunja's `service.secret` (HS256), which can sign a token for any Vikunja user. Only the incoming-bearer pass-through step uses it. The Vikunja reader ServiceAccount can read all keys of `vikunja-federation`, including `op-code-secret`. | Medium | **Open** | Always inject the cached or refreshed bearer and remove `VIKUNJA_SESSION_SECRET` from this pod. Split `op-code-secret` into its own Secret. |
| 13 | `buf.build` is a `supplemental` Poetry source, so Poetry looks on PyPI first. The buf packages' transitive dependencies use open version ranges, so a lock refresh could resolve a same-named package from PyPI. | Medium | **Fixed** | [#103](https://github.com/nijave/python-envoy-authz/pull/103) removed the buf.build index: the Envoy API modules are compiled at build time from `.proto` sources vendored with vendir, and every package in `uv.lock` comes from PyPI. Running in the `278cc78` image. |
| 14 | The native-app token responses and the authorize redirect do not send `Cache-Control: no-store` (RFC 6749 §5.1). | Low | **Fixed** | [#89](https://github.com/nijave/python-envoy-authz/pull/89); running in the `78c10e5` image. |
| 15 | Since [#93](https://github.com/nijave/python-envoy-authz/pull/93), `uv.lock` records no sha256 hashes for the 21 buf.build wheels. buf's index publishes none and uv does not compute missing ones, while `poetry.lock` recorded one per wheel. PyPI packages keep their hashes. The wheels locked at the migration matched the `poetry.lock` hashes. | Medium | **Fixed** | [#103](https://github.com/nijave/python-envoy-authz/pull/103) removed the buf packages, so every locked distribution comes from PyPI with a hash. The vendored `.proto` sources are pinned by git commit in `vendir.lock.yml` and reviewed in the PR diff. [#100](https://github.com/nijave/python-envoy-authz/pull/100), which pinned the buf hashes by hand, was closed in its favour. |

## Residual risks

- **Stateless tokens:** OP access tokens (1 h), OP refresh tokens (30 days)
  and app refresh tokens (30 days) are signed blobs with no server-side
  revocation. A rotated refresh token stays valid until its TTL. Auth-code
  single use is tracked per replica, so with two replicas and a 120 s code
  TTL, a captured code can be redeemed twice. Redeeming an OP code also needs
  the client secret. **Accepted.**
- **Plaintext hops:** federation and refresh calls to
  `http://vikunja.default.svc.cluster.local` are cleartext inside the cluster.
  The Frigate HTTPProxy upstream has no TLS, so `X-Proxy-Secret` and the
  admin identity headers cross the LAN in cleartext to the Home Assistant
  host. **Open.** The planned Istio ambient mesh would encrypt the
  in-cluster Vikunja hop, not the hop to the Home Assistant host.
- **OP signing key:** RSA 2048 with `rotationPolicy: Never`, shared by both
  replicas. Anyone who can read the Secret can sign id_tokens.
  **Accepted / monitor.**
- **Sessions after revocation:** Vikunja sessions and API tokens created
  through a certificate stay valid after that certificate is revoked.
  **Accepted / monitor.**
- **Identity `uid` charset:** `identity.py` limits UID length and whitespace
  but not its characters, and uses the first of several USER_ID attributes.
  The UID is used as the OIDC `sub`, the cache key and in logs. Only the
  homelab CA can set it. Cedar authorization (`policy_facts.py`, [#79](https://github.com/nijave/python-envoy-authz/pull/79)
  + [vmubtkube-a#1635](https://github.com/nijave/vmubtkube-a/pull/1635), made
  mandatory in [#105](https://github.com/nijave/python-envoy-authz/pull/105))
  rejects any certificate without exactly one `USER_ID` matching
  `[A-Za-z0-9._-]{1,256}`; best-effort `identity.py` stays logging/span-only.
  **Open (hardening).**
- **Provider validation errors:** validation runs after `${VAR}`
  interpolation, so a malformed `providers.yaml` put secret values into the
  Pydantic `ValidationError` at startup. A missing field printed the end of
  the provider entry, where `extra.session_secret` sits; a wrong type printed
  the value. [#98](https://github.com/nijave/python-envoy-authz/pull/98)
  hides the input in these errors. **Fixed.**

## Verification references

- Application: `uv run python scripts/gen_protos.py`, `uv run pytest`,
  `uv run ruff check .`.
- Manifests: `sh .ci/validate.sh` in `vmubtkube-a`.
