# ext_authz gRPC Client Authentication Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to carry out this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The python-envoy-authz gRPC listener accepts only callers that present a certificate from a dedicated CA that only Contour's Envoy and the authz health probe hold.

**Architecture:** cert-manager creates a self-signed CA in `projectcontour` and issues two client certificates from it: one for Envoy, one for the health probe. Contour presents the Envoy certificate through its global `tls.envoy-client-certificate` setting, and the app requires client certificates signed by that CA whenever `GRPC_CLIENT_CA_PATH` names a CA file. Contour sends this certificate to every TLS upstream and the kube-apiserver rejects it, so the OIDC discovery route stops proxying to the apiserver first.

**Tech Stack:** Python 3.15, grpcio, pytest, uv (`nijave/python-envoy-authz`); cert-manager, Contour 1.33.8, Envoy 1.40.2, Argo CD (`nijave/vmubtkube-a`).

**Spec:** `SECURITY.md` finding 2 ("Open: client authentication on the gRPC listener"). No separate design document exists; the decisions below are the design.

## Decisions

- **Dedicated CA, managed by cert-manager.** A namespaced `Issuer` in `projectcontour` means only principals that can create Certificates there can get a client certificate. The app trusts any certificate from this CA and does no per-certificate identity check, because the CA issues only the Envoy and probe certificates.
- **OIDC discovery moves to `directResponsePolicy`.** Contour 1.33.8 attaches `tls.envoy-client-certificate` to every HTTPProxy TLS cluster as well as ExtensionService clusters (`internal/dag/httpproxy_processor.go`). The kube-apiserver answers `/.well-known/openid-configuration` and `/openid/v1/jwks` with 401 when the request presents an untrusted client certificate (checked 2026-12-20; 200 without one). AWS IRSA reads those documents, and cert-manager's Route53 solver depends on IRSA. The argocd-server and woodpecker-server-gui TLS upstreams return the same status with or without an untrusted client certificate. Rejected alternative: patching Contour to support a per-ExtensionService client certificate, because that means maintaining a Contour fork.
- **No report-only mode.** In grpc Python, `require_client_auth=False` makes the server not request a client certificate, so a non-enforcing stage cannot see whether Envoy presents one. Contour's CDS output (Task 3) is the check before enforcement.
- **P-384 CA.** The CA key is ECDSA P-384; client certificates are ECDSA P-256, which the CA signs with SHA-384. A grpc Python server with `require_client_auth=True` accepted that chain and rejected a client without a certificate (checked 2026-12-20).
- **The server certificate does not change.** It stays `python-envoy-authz-tls-cert` from the `k8s` ClusterIssuer, and the ExtensionService `validation` block stays unchanged.

## Global Constraints

- Rollout order: Task 1 merged and its image deployed, then Task 2 live and verified, then Task 3a live with every Certificate Ready, then Task 3b live and verified, then Task 4. Do not start a task until you have verified the previous one in the cluster.
- Resource names: Issuers `authz-mtls-selfsigned` and `authz-mtls`; Certificates and Secrets `authz-mtls-ca`, `envoy-authz-client`, `python-envoy-authz-probe-client`; all in namespace `projectcontour`.
- App setting: `GRPC_CLIENT_CA_PATH` (`Settings.grpc_client_ca_path: str | None = None`). Mount paths: `/var/lib/authz-mtls/ca.crt` and `/var/lib/authz-probe/tls.crt` and `/var/lib/authz-probe/tls.key`.
- CA certificate: ECDSA P-384, `duration: 87600h`, `privateKey.rotationPolicy: Never`, so a renewed CA keeps its key and existing client certificates still verify. Client certificates: ECDSA P-256.
- Never mount the `authz-mtls-ca` Secret's `tls.key` into a pod. Mount only `tls.crt`, as `ca.crt`.
- Every Secret volume in the authz Deployment uses `defaultMode: 0440`; the pod runs as UID/GID 1000 with `fsGroup: 1000` and a read-only root filesystem.
- App gates: `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check envoy_authz tests scripts`. Manifest gate: `sh .ci/validate.sh` in `vmubtkube-a`.

## Review Focus

- **Enforcement goes live while Envoy presents no client certificate.** Every `Check()` fails and every mTLS host returns 403. Task 3 Step 5 must show the client certificate in CDS before Task 4 starts; Task 4 Step 5 is the rollback.
- **Contour references `envoy-authz-client` while the Secret is missing, or someone deletes it later.** Contour drops every HTTPProxy route. Task 3 lands the Certificates (3a) and verifies them before the Contour change (3b); 3b's comment says to reissue with `cmctl renew`.
- **The global client certificate reaches another TLS upstream that checks client certificates.** The OIDC routes would return 401 and IRSA would fail. Task 2 removes that upstream; Task 3 Step 6 rechecks the OIDC and webhook routes.
- **A CA renewal changes the CA key.** Existing Envoy and probe certificates would stop verifying. Task 3 pins `rotationPolicy: Never`, and Task 3 Step 3 checks it.
- **`GRPC_CLIENT_CA_PATH` names an empty or missing file.** The server must fail to start, never run without client authentication. Covered by Task 1 Step 1 tests.
- **UID 1000 cannot read the probe certificate.** New pods never become Ready and the rollout stalls while the old pods keep serving. Task 4 Step 3 checks the rollout and the mounted file modes.

---

### Task 1: Require client certificates on the gRPC listener when given a client CA

Repository: `nijave/python-envoy-authz`.

**Files:**
- Change: `envoy_authz/config.py` (`Settings`, transport block)
- Change: `envoy_authz/__main__.py` (`build_grpc_server`)
- Change: `tests/unit/test_main.py` (`_build_and_capture_pool` stub, new tests)
- Create: `tests/integration/test_grpc_client_auth.py`
- Change: `README.md` (the "GRPC_PORT (default 5000, mTLS)" sentence), `docs/federation.md` (configuration table)

**Interfaces:**
- Produces: `Settings.grpc_client_ca_path: str | None = None`; `_grpc_server_credentials(settings: Settings) -> grpc.ServerCredentials` in `envoy_authz/__main__.py`, used by `build_grpc_server`. Tasks 3 and 4 rely only on the env var name `GRPC_CLIENT_CA_PATH`.

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_main.py`, change the stub in `_build_and_capture_pool` to `lambda pairs, **kwargs: object()`, then add tests that call `_grpc_server_credentials` with `grpc.ssl_server_credentials` replaced by a capturing stub:

```python
def test_grpc_credentials_require_client_certs_when_client_ca_configured(...):
    # tmp_path / "client-ca.crt" contains b"CA PEM"
    assert captured["root_certificates"] == b"CA PEM"
    assert captured["require_client_auth"] is True

def test_grpc_credentials_without_client_ca_keep_server_only_tls(...):
    assert captured.get("root_certificates") is None
    assert captured.get("require_client_auth", False) is False

def test_grpc_credentials_refuse_an_empty_client_ca_file(...):
    with pytest.raises(ValueError, match="GRPC_CLIENT_CA_PATH"):
        main_module._grpc_server_credentials(settings)

def test_grpc_credentials_refuse_a_missing_client_ca_file(...):
    with pytest.raises(FileNotFoundError):
        main_module._grpc_server_credentials(settings)
```

In `tests/integration/test_grpc_client_auth.py`, start a real server on port 0 with `_grpc_server_credentials` and `register_services(server, ha_config)`. Use `_SERVER_KEY` and `_SERVER_CERT` from `tests.conftest` as the server pair. Build the client CA in the test file with `cryptography` in the same shape as Task 3: an ECDSA P-384 CA (`BasicConstraints` CA:TRUE) and an ECDSA P-256 client certificate (EKU clientAuth) that it signs with SHA-384. Then call `grpc.health.v1` `Health.Check` with `grpc.ssl_target_name_override="localhost"`:

```python
def test_client_with_a_cert_from_the_client_ca_is_served():
    assert resp.status == health_pb2.HealthCheckResponse.SERVING

def test_client_without_a_cert_is_rejected():
    assert exc.value.code() == grpc.StatusCode.UNAVAILABLE

def test_client_with_a_cert_from_another_ca_is_rejected():
    # client cert from _build_signed_cert(..., _TRUSTED_CA_KEY, _TRUSTED_CA)
    assert exc.value.code() == grpc.StatusCode.UNAVAILABLE
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_main.py tests/integration/test_grpc_client_auth.py -q`
Expected: FAIL with `AttributeError: ... has no attribute '_grpc_server_credentials'`.

- [ ] **Step 3: Write the code**

Add `grpc_client_ca_path: str | None = None` to `Settings`, next to `tls_key_path`. Add `_grpc_server_credentials(settings: Settings) -> grpc.ServerCredentials`: read the key pair as `build_grpc_server` does today. When `grpc_client_ca_path` has a value, read that file, raise `ValueError` naming `GRPC_CLIENT_CA_PATH` if the file is empty, and return `grpc.ssl_server_credentials(pairs, root_certificates=ca, require_client_auth=True)`; otherwise return `grpc.ssl_server_credentials(pairs)`. `build_grpc_server` uses it. In `README.md`, describe port 5000 as TLS that requires client certificates whenever `GRPC_CLIENT_CA_PATH` names a CA file. In `docs/federation.md`, add the row `| GRPC_CLIENT_CA_PATH | *(unset)* | PEM CA; with a value, gRPC clients must present a certificate it signed |`.

- [ ] **Step 4: Run the gates**

Run: `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check envoy_authz tests scripts`
Expected: all pass, with 7 more tests than before.

- [ ] **Step 5: Commit, open the PR, merge, and deploy**

```bash
git add envoy_authz/config.py envoy_authz/__main__.py tests/unit/test_main.py tests/integration/test_grpc_client_auth.py README.md docs/federation.md
git commit -m "feat(grpc): require client certificates when GRPC_CLIENT_CA_PATH is set"
```

After merge, wait for the Renovate digest PR in `vmubtkube-a` to deploy the new image. Confirm the deployed digest matches the image tagged with the merge commit's first 8 characters: `regctl image digest registry.apps.nickv.me/nijave/python-envoy-authz:<sha8>`. Without the variable, behavior does not change.

### Task 2: Serve the OIDC discovery documents from the HTTPProxy

Repository: `nijave/vmubtkube-a`.

**Files:**
- Change: `oidc-endpoint.yaml` (HTTPProxy `kube-apiserver-oidc` routes and header comment)
- Change: `cm-secret-propagator.yaml` (remove the `default/kube-root-ca.crt = kube-apiserver-ca` mapping and its comment; this route was its only consumer)
- Change: `docs/irsa.md`, and the control-plane rebuild runbook `infra/k8s/control-plane-rebuild.md` (outside this repo): after a service-account signing key changes, regenerate both bodies.

**Interfaces:**
- Produces: `https://oidc-k8s.apps.somemissing.info` serves both documents without a TLS upstream, which Task 3 requires.

- [ ] **Step 1: Capture the documents**

Run: `kubectl get --raw /.well-known/openid-configuration` and `kubectl get --raw /openid/v1/jwks`
Expected: two JSON documents, each well under Envoy's 4 KiB direct-response limit (245 and 462 bytes on 2026-12-20).

- [ ] **Step 2: Replace each route's `services` with a direct response**

```yaml
    - conditions:
        - prefix: /.well-known/openid-configuration
      directResponsePolicy:
        statusCode: 200
        body: '<verbatim output of Step 1>'
```

Do the same for `/openid/v1/jwks`. Do not add `responseHeadersPolicy`: Contour 1.33.8 applies route response headers only to routes with services, never to direct responses, so Envoy serves both bodies as `text/plain`. AWS documents a JSON body, not a content type; Step 4's STS call checks it. In the header comment, state why: Contour's Envoy client certificate goes to every TLS upstream and the apiserver returns 401 for it. Also state the rebuild-runbook step. Leave the `service-account-issuer-discovery-anonymous` ClusterRoleBinding and the `kubernetes` Service annotation unchanged.

- [ ] **Step 3: Check the manifests**

Run: `sh .ci/validate.sh`
Expected: `All manifests valid.`

- [ ] **Step 4: Commit, open the PR, merge, then verify through Envoy**

```bash
git add oidc-endpoint.yaml cm-secret-propagator.yaml docs/irsa.md
git commit -m "fix(oidc): serve discovery documents without an apiserver upstream"
```

After Argo syncs, run:
`for p in /.well-known/openid-configuration /openid/v1/jwks; do diff <(curl -s --resolve oidc-k8s.apps.somemissing.info:443:192.168.240.13 https://oidc-k8s.apps.somemissing.info$p | jq -S .) <(kubectl get --raw $p | jq -S .) && echo "$p ok"; done`
Expected: both paths print `ok`. Then confirm IRSA end to end:
`aws sts assume-role-with-web-identity --role-arn "$(kubectl get clusterissuer letsencrypt-route53-production -o jsonpath='{.spec.acme.solvers[0].dns01.route53.role}')" --role-session-name oidc-check --web-identity-token "$(kubectl -n cert-manager create token k8s-cert-manager --audience sts.amazonaws.com --duration 10m)" --query Credentials.Expiration --output text`
Expected: an expiry timestamp, not `InvalidIdentityToken`.

### Task 3: Create the dedicated CA and make Envoy present a client certificate

Repository: `nijave/vmubtkube-a`.

Two PRs, merged in order, because they land through different Argo CD Applications: the Certificates through `vmubtkube-a`, the Contour ConfigMap through `contour`. Contour 1.33.8 drops every HTTPProxy route (`SecretNotValid`) while `tls.envoy-client-certificate` names a missing Secret, so the Secret must exist before Contour references it. 3a's PR targets Task 2's branch, and 3b's PR targets 3a's.

**Files:**
- 3a: `python-envoy-authz.yaml` (append the resources below)
- 3b: `vendored/contour/patch-configmap.yaml` (`tls:` block). Reloader already restarts Contour when this ConfigMap changes.

**Interfaces:**
- Consumes: Task 2 verified.
- Produces: Secrets `authz-mtls-ca` (CA; Task 4 mounts only `tls.crt`) and `python-envoy-authz-probe-client` (Task 4 probes). Envoy presents `envoy-authz-client` to the authz ExtensionService.

- [ ] **Step 1: Add the cert-manager resources (3a)**

`Issuer/authz-mtls-selfsigned` with `selfSigned: {}`. `Certificate/authz-mtls-ca` with `isCA: true`, `commonName: authz-mtls-ca`, `secretName: authz-mtls-ca`, `duration: 87600h`, `renewBefore: 720h`, and `privateKey: {algorithm: ECDSA, size: 384, rotationPolicy: Never}`, issued by `authz-mtls-selfsigned`. `Issuer/authz-mtls` with `ca.secretName: authz-mtls-ca`. Then two Certificates issued by `authz-mtls`, each with `usages: [digital signature, client auth]` and `privateKey: {algorithm: ECDSA, size: 256, rotationPolicy: Always}`, using cert-manager's default duration: `envoy-authz-client` (`commonName: envoy`) and `python-envoy-authz-probe-client` (`commonName: python-envoy-authz-probe`).

- [ ] **Step 2: Check, commit, open the 3a PR, and merge**

Run: `sh .ci/validate.sh`; expected: `All manifests valid.` Commit `feat(authz): issue client certificates from a dedicated CA`.

- [ ] **Step 3: Verify the certificates**

Run: `kubectl -n projectcontour get certificate authz-mtls-ca envoy-authz-client python-envoy-authz-probe-client`
Expected: all three `READY True`. Then `kubectl -n projectcontour get certificate authz-mtls-ca -o jsonpath='{.spec.privateKey.rotationPolicy}'` prints `Never`.

- [ ] **Step 4: Point Contour at the Envoy certificate (3b), then merge after Step 3 and Task 2 pass**

```yaml
    tls:
      envoy-client-certificate:
        name: envoy-authz-client
        namespace: projectcontour
```

In the comment above it, say that a missing or invalid Secret drops every HTTPProxy route and that reissuing uses `cmctl renew -n projectcontour envoy-authz-client`, never a Secret delete. Run `sh .ci/validate.sh`; expected: `All manifests valid.` Commit `feat(contour): present the authz client certificate to TLS upstreams`.

- [ ] **Step 5: Verify that Contour tells Envoy to present the certificate**

Run: `kubectl -n projectcontour rollout status deploy/contour`, then
`timeout 15 kubectl -n projectcontour exec deploy/contour -c contour -- contour cli cds --cafile=/certs/ca.crt --cert-file=/certs/tls.crt --key-file=/certs/tls.key > cds.json`
Expected: the `extension/projectcontour/python-envoy-authz` cluster's transport socket now contains `tls_certificate_sds_secret_configs` naming `envoy-authz-client`. Before this task it has only a validation context. `kubectl get httpproxy -A` shows no proxy with status `invalid`, and `kubectl -n projectcontour get extensionservice python-envoy-authz` shows no `SecretNotValid` condition.

- [ ] **Step 6: Recheck the other TLS upstreams and the gate**

Expected: Task 2's OIDC check still prints `ok` twice. The argocd and woodpecker webhook HTTPProxies return the same status as before. `kubectl -n projectcontour logs deploy/python-envoy-authz --since=2m | grep -c '"Request received"'` is greater than 0.

### Task 4: Enforce client certificates on the authz Deployment

Repository: `nijave/vmubtkube-a`, then `nijave/python-envoy-authz` for `SECURITY.md`.

**Files:**
- Change: `python-envoy-authz.yaml` (Deployment `python-envoy-authz`: env, volumes, volumeMounts, probes)
- Change: `SECURITY.md` in `nijave/python-envoy-authz` (finding 2)

**Interfaces:**
- Consumes: Task 1's `GRPC_CLIENT_CA_PATH` in the deployed image; Task 3's Secrets and its verified CDS output.

- [ ] **Step 1: Change the Deployment**

Add the env var `GRPC_CLIENT_CA_PATH=/var/lib/authz-mtls/ca.crt`. Add the volume `authz-mtls-ca` (Secret `authz-mtls-ca`, `defaultMode: 0440`, `items: [{key: tls.crt, path: ca.crt}]`), mounted read-only at `/var/lib/authz-mtls`. Add the volume `probe-client` (Secret `python-envoy-authz-probe-client`, `defaultMode: 0440`, items `tls.crt` and `tls.key`), mounted read-only at `/var/lib/authz-probe`. Append `-tls-client-cert=/var/lib/authz-probe/tls.crt` and `-tls-client-key=/var/lib/authz-probe/tls.key` to both the liveness and readiness `grpc_health_probe` commands.

- [ ] **Step 2: Check, commit, open the PR, and merge**

Run: `sh .ci/validate.sh`; expected: `All manifests valid.` Commit `feat(authz): require client certificates on the ext_authz listener`.

- [ ] **Step 3: Verify the rollout and the calls from Envoy**

Run: `kubectl -n projectcontour rollout status deploy/python-envoy-authz`
Expected: it completes. `kubectl -n projectcontour exec deploy/python-envoy-authz -- stat -c '%a' /var/lib/authz-probe/tls.key` prints `440`. The new pods log `"Request received"` lines within two minutes, and an mTLS-fronted host (for example `https://ha.apps.somemissing.info`) still loads from a device with a client certificate.

- [ ] **Step 4: Verify that the listener rejects callers without a certificate from the new CA**

Run inside an authz pod, which bypasses the NetworkPolicy:
`kubectl -n projectcontour exec deploy/python-envoy-authz -- grpc_health_probe -addr=:5000 -tls -tls-ca-cert=/var/lib/tls/ca.crt -tls-server-name=python-envoy-authz`
Expected: non-zero exit with a connection error. The same command with the two `-tls-client-*` flags prints `status: SERVING`.

- [ ] **Step 5: Roll back if Step 3 shows no calls from Envoy**

Revert the Step 2 commit in `vmubtkube-a` and let Argo sync. The pods return to TLS without client authentication. Then repeat Task 3 Step 5.

- [ ] **Step 6: Update SECURITY.md**

In finding 2, mark client authentication on the gRPC listener as fixed by this rollout, and keep the `FRIGATE_X_PROXY_SECRET` rotation item until someone rotates the secret. Commit `docs: update security findings status` and open a PR.
