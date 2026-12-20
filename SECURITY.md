# Security review — findings and status

Review date: 2026-12-20

Scope: static review of the `python-envoy-authz` application and its deployment
in `nijave/vmubtkube-a` (`python-envoy-authz.yaml`, Contour `HTTPProxy`
client-validation config, Vikunja integration, and homelab PKI/CRL wiring).

Status values: **Fixed** (PR open/merged), **Partially fixed**, **Open**,
**Accepted** (known tradeoff).

## Findings

| # | Finding | Severity | Status | PRs / notes |
|---|---------|----------|--------|-------------|
| 1 | Injected `Authorization` and `X-Proxy-Secret` headers used Envoy's default `APPEND_IF_EXISTS_OR_ADD`, so a client-supplied header could shadow the injected credential. | High | **Fixed** | [#80](https://github.com/nijave/python-envoy-authz/pull/80) — both request-header injections now use `OVERWRITE_IF_EXISTS_OR_ADD`; regression tests added. |
| 2 | The ext_authz gRPC service has no transport client authentication and trusts caller-supplied `attributes.source.certificate`; its ClusterIP was reachable by all pods/LAN, allowing direct `Check()` calls that leak `X-Proxy-Secret` or mint federated Vikunja bearers with any valid CA-signed leaf PEM. | High | **Fixed (mitigated)** | [#1711](https://github.com/nijave/vmubtkube-a/pull/1711) — Ingress NetworkPolicy allows gRPC (5000) only from Contour Envoy pods and OP (5001) only from Vikunja pods. Contour's `ExtensionService` API has no client-certificate field, so transport auth remains server-only TLS; the NetworkPolicy is the caller boundary. |
| 3 | Certificate revocation was not enforced: `HA_CRL` was commented out and no HTTPProxy set `crlSecret`; the app also skipped expired/empty CRLs (fail-open). | High | **Fixed** | [#1712](https://github.com/nijave/vmubtkube-a/pull/1712) wires `HA_CRL` from `projectcontour/pki-crl` and adds `crlSecret` to all HA-mTLS HTTPProxies via a `TLSCertificateDelegation`. [#81](https://github.com/nijave/python-envoy-authz/pull/81) makes expired, empty, or invalid configured CRLs fail startup closed. |
| 4 | Authorization is a global "any valid HA certificate" gate: service certs (`sleep-worker`, `blackbox-exporter`) and any device cert pass every mTLS-fronted app; the Frigate proxy injects `x-forwarded-user: admin` for every allowed request. | High | **Open** | Per-application Cedar policy implementation is open in [#79](https://github.com/nijave/python-envoy-authz/pull/79) but not merged. Until it lands, every valid HA client cert remains accepted across all mTLS vhosts and Frigate admin identity headers remain unconditional. |
| 5 | Vikunja's Service published a plain-HTTP LAN DNS name (`vikunja.k8s.somemissing.info`) via external-dns, bypassing the Contour mTLS/ext_authz gate. | Medium | **Fixed** | [#1713](https://github.com/nijave/vmubtkube-a/pull/1713) removes the external-dns annotation and updates comments. Existing DNS record may need external-dns prune/sync confirmation. |
| 6 | The unauthenticated Frigate `/api/metrics` bypass allowed any source, exposing metrics on an internet-facing hostname. | Medium | **Fixed** | [#82](https://github.com/nijave/python-envoy-authz/pull/82) restricts the no-cert bypass to RFC1918 IPv4 sources (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); missing, public, IPv6, or malformed sources fail closed. Cert-authenticated requests remain unaffected. |
| 7 | OP endpoints read unbounded request bodies before authentication (OOM DoS on port 5001) and FastAPI docs/openapi endpoints were exposed. | Medium | **Fixed (body cap/docs); residual availability risk** | [#83](https://github.com/nijave/python-envoy-authz/pull/83) disables `/docs`, `/redoc`, `/openapi.json` and enforces a 16 KiB capped body reader on `/oauth/token` and POST `/oauth/userinfo`. Residual: the 15s httpx Vikunja timeout is still longer than the 5s Contour ext_authz response timeout, so authenticated bursts can pin worker threads after Envoy cancels. |
| 8 | Full request paths (including OAuth `code`/`state` and other query secrets) were written to INFO logs and `authz.path` span attributes. | Medium | **Fixed** | [#84](https://github.com/nijave/python-envoy-authz/pull/84) strips query strings and caps logged/traced paths at 256 chars; routing still uses the raw path. |
| 9 | Container ran as root with permissive security context and loose secret modes; build image also retains `build-essential`/`curl`, uses an unpinned base tag, and installs Poetry/grpc_health_probe without checksum verification. | Medium | **Partially fixed** | Non-root/permissions fixed by [#85](https://github.com/nijave/python-envoy-authz/pull/85) (UID/GID 1000, `USER app`, OP key loader accepts read-only 0440 mounts) and [#1714](https://github.com/nijave/vmubtkube-a/pull/1714) (`runAsNonRoot`, `fsGroup`, dropped caps, read-only rootfs, `automountServiceAccountToken: false`, 0440 secret modes). Remaining image-build hardening (pinned base digest, checksum verification, removing build tooling) is **Open**. |
| 10 | `.dockerignore` did not exclude `.env`/`.env.*`, `.superpowers/`, `.claude/`, or `.coverage`, while `COPY . /app` copies the build context and the app loads `.env`. | Medium/Low | **Fixed** | [#86](https://github.com/nijave/python-envoy-authz/pull/86) adds the exclusions. |

## Additional residual risks / notes

These were noted during the review and are not covered by the fix PRs above:

- **Stateless token revocation:** OP access tokens (1h), OP refresh tokens (30d), and app refresh tokens (30d) are signed self-contained blobs with no server-side revocation; rotation does not invalidate the previous refresh token. Auth-code single-use `jti` tracking is per replica, so cross-replica replay is possible within the code TTL (120s in deployment) if a code is captured. This is a documented multi-replica tradeoff. **Status: Accepted.**
- **Plaintext in-cluster Vikunja calls:** `VIKUNJA_API_BASE` uses `http://vikunja.default.svc.cluster.local`; federation/refresh traffic (refresh cookie, auth codes, tokens) is cleartext inside the cluster. No NetworkPolicy egress restriction is in place for this workload. **Status: Accepted / monitor.**
- **OP signing key:** RSA 2048-bit, 10-year certificate with `rotationPolicy: Never`, shared by both replicas; anyone reading the Secret can mint id_tokens. Key file handling is `0600`/no key in git/image. **Status: Accepted / monitor.**
- **Identity `uid` charset:** `identity.py` bounds UID length/whitespace but does not restrict characters; it is used as OIDC `sub`/`preferred_username`, cache key, and log value. Current PKI values are safe; stricter validation is part of the proposed Cedar design. **Status: Open (hardening).**
- **Provider validation errors:** malformed `providers.yaml` can include truncated provider input (including secret prefixes) in a Pydantic `ValidationError` at startup. **Status: Open (hardening).**
- **Image registry:** the private registry accepts unauthenticated pushes and is LAN-only; deployed images are digest-pinned, and Renovate digest updates are PR-gated. **Status: Accepted (mitigated by digest pinning + review).**

## Verification references

- Application gates: `PYTHONPATH=$PWD .venv/bin/pytest -q`, `.venv/bin/ruff check .`, `.venv/bin/ruff format --check envoy_authz tests` (note: repo-wide `ruff format --check` has pre-existing markdown formatting drift under `docs/superpowers/`).
- Manifest gates: `sh .ci/validate.sh`.
