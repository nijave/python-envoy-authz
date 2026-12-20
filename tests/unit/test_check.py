"""Unit tests for AuthorizationService.Check, including federation.

These exercise the servicer directly (no real gRPC/TLS). The real-TLS gRPC
suite lives in tests/integration/test_check.py and is untouched here.
"""

import logging
import time

import httpx
import respx
from envoy.type.v3 import http_status_pb2
from google.rpc import code_pb2

from envoy_authz.grpc_service import AuthorizationService


def test_check_redacts_sensitive_headers_from_the_debug_log(
    ha_config, check_request, trusted_client_cert_pem, caplog
):
    """The `Headers: …` DEBUG line must never emit a credential verbatim.

    Envoy forwards the client's own `Authorization` / `Cookie` headers on every
    request, so logging the header dict as-is writes bearer tokens and session
    cookies to the log at DEBUG.
    """
    request = check_request(
        host="home.apps.somemissing.info",
        path="/api/v1",
        client_cert_pem=trusted_client_cert_pem,
    )
    request.attributes.request.http.headers["authorization"] = (
        "Bearer s3cret-bearer-value"
    )
    request.attributes.request.http.headers["cookie"] = "jwt=s3cret-cookie-value"
    request.attributes.request.http.headers["proxy-authorization"] = (
        "Basic s3cret-basic"
    )
    request.attributes.request.http.headers["x-request-id"] = "not-a-secret"
    request.attributes.request.http.headers["x-proxy-secret"] = "s3cret-proxy"
    request.attributes.request.http.headers[":path"] = "/?code=s3cret-code"

    caplog.set_level(logging.DEBUG, logger="envoy_authz.grpc_service")
    AuthorizationService(ha_config).Check(request, None)

    messages = [record.getMessage() for record in caplog.records]
    header_logs = [message for message in messages if message.startswith("Headers:")]
    # Assert the line is still emitted, so deleting it cannot pass this test
    # vacuously, and that only the sensitive values were replaced.
    assert len(header_logs) == 1
    assert "***" in header_logs[0]
    assert "not-a-secret" in header_logs[0]
    for message in messages:
        assert "s3cret-bearer-value" not in message
        assert "s3cret-cookie-value" not in message
        assert "s3cret-basic" not in message
        assert "s3cret-proxy" not in message
        assert "s3cret-code" not in message


def test_check_log_and_span_paths_do_not_leak_query_secrets(
    grpc_servicer, email_client_cert_pem, caplog
):
    """Query-string secrets (OAuth codes, state) must never reach logs.

    Envoy's request.path includes the query string, so the OIDC callback
    navigation arrives as /auth/openid/broker?code=...&state=.... Both the
    `Request received` log extra and the span attribute must carry only the
    sanitized path; the raw path stays in decision logic only.
    """
    caplog.set_level(logging.DEBUG, logger="envoy_authz.grpc_service")
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/auth/openid/broker?code=SUPERSECRET&state=STATEVALUE",
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    resp = grpc_servicer.servicer.Check(req, None)

    # The OIDC path itself is still pass-through: the decision is unchanged.
    assert resp.status.code == code_pb2.OK
    assert [h.header.key for h in resp.ok_response.headers] == []

    received = [r for r in caplog.records if r.getMessage() == "Request received"]
    assert len(received) == 1
    assert received[0].path == "/auth/openid/broker"

    rendered = [record.getMessage() + str(vars(record)) for record in caplog.records]
    assert len(rendered) > 0
    for message in rendered:
        assert "SUPERSECRET" not in message
        assert "STATEVALUE" not in message


@respx.mock
def test_check_injects_federated_bearer(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    # No incoming bearer, no cache → federate → inject Authorization.
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    import jwt as pyjwt

    bearer = pyjwt.encode(
        {"id": "1", "exp": int(time.time()) + 600, "type": "access"},
        "test-secret-key",
        algorithm="HS256",
    )
    respx.post("http://localhost:3456/api/v1/auth/openid/broker/callback").mock(
        return_value=httpx.Response(
            200,
            headers={"set-cookie": "vikunja_refresh_token=fresh-rt; HttpOnly"},
            json={"token": bearer},
        )
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=email_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    added = {h.header.key: h.header.value for h in resp.ok_response.headers}
    assert added["Authorization"] == f"Bearer {bearer}"


@respx.mock
def test_check_federated_bearer_overwrites_client_authorization_header(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    # Envoy applies OkHttpResponse.headers by the deprecated `append` field
    # alone and ignores `append_action`. Unset `append` overwrites a
    # client-supplied Authorization header; `append=true` would add ours after
    # it, letting upstream read another user's bearer first.
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    import jwt as pyjwt

    bearer = pyjwt.encode(
        {"id": "1", "exp": int(time.time()) + 600, "type": "access"},
        "test-secret-key",
        algorithm="HS256",
    )
    respx.post("http://localhost:3456/api/v1/auth/openid/broker/callback").mock(
        return_value=httpx.Response(
            200,
            headers={"set-cookie": "vikunja_refresh_token=fresh-rt; HttpOnly"},
            json={"token": bearer},
        )
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=email_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    injected = [h for h in resp.ok_response.headers if h.header.key == "Authorization"]
    assert len(injected) == 1
    assert not injected[0].HasField("append")


def test_check_allows_through_when_get_bearer_returns_none(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    # get_bearer returns None → OK with NO Authorization header (client's
    # incoming bearer was verified locally).
    from envoy_authz.plugins import vikunja as vikunja_plugin

    monkeypatch.setattr(vikunja_plugin, "get_bearer", lambda *a, **k: None)
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=email_client_cert_pem,
        bearer="client-bearer",
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    added = {h.header.key: h.header.value for h in resp.ok_response.headers}
    assert "Authorization" not in added


def test_check_document_navigation_returns_bootstrap_page(
    grpc_servicer, email_client_cert_pem
):
    """A real browser navigation (Sec-Fetch-Dest: document) to a federated
    host gets a denied_response whose HTTP status is 200 and whose body is a
    page that stores `state` and navigates to the callback — mirroring
    Vikunja's own "Login" button — rather than the silent Authorization
    header, which a browser SPA can never see."""
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/",
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == http_status_pb2.StatusCode.OK
    added = {h.header.key: h.header.value for h in resp.denied_response.headers}
    assert added["Content-Type"] == "text/html; charset=utf-8"
    assert "localStorage.setItem('state'" in resp.denied_response.body
    assert "/auth/openid/broker?code=" in resp.denied_response.body


def test_check_bootstrap_page_is_not_cacheable(grpc_servicer, email_client_cert_pem):
    """The bootstrap page embeds a single-use, short-TTL authorization code, so
    it must never be reused from the browser HTTP cache or a PWA service worker
    (a replayed stale code fails at the OP with `invalid_grant`)."""
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/",
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    resp = grpc_servicer.servicer.Check(req, None)
    headers = [h.header for h in resp.denied_response.headers]
    cache_control = [h.value for h in headers if h.key == "Cache-Control"]
    assert cache_control == ["no-store"]
    added = {h.key: h.value for h in headers}
    assert added["Content-Type"] == "text/html; charset=utf-8"


def test_check_denies_bootstrap_when_cert_has_no_email(
    grpc_servicer, trusted_client_cert_pem
):
    # trusted_client_cert_pem carries no rfc822Name SAN — same "cannot
    # provision a downstream user" constraint as the existing federate() path.
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/",
        client_cert_pem=trusted_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == http_status_pb2.StatusCode.Unauthorized


def test_check_denies_federation_when_cert_has_no_uid(
    grpc_servicer, no_uid_client_cert_pem
):
    # A verified leaf without a UID fails policy identity before federation:
    # keying on its per-device CN would fork the user, so the ACL layer
    # (not the federation fallback) must deny it with 403.
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=no_uid_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == http_status_pb2.StatusCode.Forbidden


def test_check_frontend_oidc_path_passes_through_untouched(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    """The callback page the bootstrap script navigates to must render
    normally, not get intercepted into another bootstrap page (which would
    loop) or federated (get_bearer must not run for it)."""
    from envoy_authz.plugins import vikunja as vikunja_plugin

    def _boom(*a, **k):
        raise AssertionError("get_bearer must not run on Vikunja's own OIDC path")

    monkeypatch.setattr(vikunja_plugin, "get_bearer", _boom)
    # Real Envoy always includes the query string in `path` — this is exactly
    # how the bootstrap script's own navigation (?code=...&state=...) arrives.
    # A bare-path comparison with no query string would pass vacuously here.
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/auth/openid/broker?code=abc123&state=xyz789",
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    assert [h.header.key for h in resp.ok_response.headers] == []


def test_check_backend_oidc_callback_path_passes_through_untouched(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    """The frontend's own POST redeeming the code must reach Vikunja
    untouched too, even though it is not a document navigation."""
    from envoy_authz.plugins import vikunja as vikunja_plugin

    def _boom(*a, **k):
        raise AssertionError("get_bearer must not run on Vikunja's own OIDC path")

    monkeypatch.setattr(vikunja_plugin, "get_bearer", _boom)
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/auth/openid/broker/callback",
        client_cert_pem=email_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    assert [h.header.key for h in resp.ok_response.headers] == []


def test_check_denies_503_on_retryable_federation_failure(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    # Vikunja 5xx → retryable → 503.
    from envoy_authz.federator.vikunja import DownstreamError
    from envoy_authz.plugins import vikunja as vikunja_plugin

    monkeypatch.setattr(
        vikunja_plugin,
        "get_bearer",
        lambda *a, **k: (_ for _ in ()).throw(
            DownstreamError("callback 500", retryable=True)
        ),
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=email_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert (
        resp.denied_response.status.code
        == http_status_pb2.StatusCode.ServiceUnavailable
    )  # 503
    assert resp.denied_response.body == '{"error": "Unauthorized"}'


def test_check_denies_401_on_terminal_federation_failure(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    # Vikunja 4xx → terminal → 401.
    from envoy_authz.federator.vikunja import DownstreamError
    from envoy_authz.plugins import vikunja as vikunja_plugin

    monkeypatch.setattr(
        vikunja_plugin,
        "get_bearer",
        lambda *a, **k: (_ for _ in ()).throw(
            DownstreamError("callback 403", retryable=False)
        ),
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=email_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert (
        resp.denied_response.status.code == http_status_pb2.StatusCode.Unauthorized
    )  # 401
    assert resp.denied_response.body == '{"error": "Unauthorized"}'


def test_check_denies_401_when_subject_derivation_fails(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    """Regression: derive_subject's identity re-parse (when the best-effort
    parse earlier in Check already failed) was unprotected, so a raise there
    escaped Check entirely instead of denying — contradicting "parsing is
    best-effort and must never affect the decision" for federation hosts."""
    from envoy_authz.plugins import vikunja as vikunja_plugin

    monkeypatch.setattr(
        vikunja_plugin,
        "derive_subject",
        lambda *a, **k: (_ for _ in ()).throw(ValueError("boom")),
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1",
        client_cert_pem=email_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert (
        resp.denied_response.status.code == http_status_pb2.StatusCode.Unauthorized
    )  # 401
    assert resp.denied_response.body == '{"error": "Unauthorized"}'


def test_check_frigate_path_still_injects_x_proxy_secret(
    grpc_servicer, trusted_client_cert_pem, frigate_secret, monkeypatch
):
    # Regression: the Frigate path must keep working unchanged (orthogonal to
    # federation). get_bearer must NOT be called on the Frigate path.
    from envoy_authz.plugins import vikunja as vikunja_plugin

    called = {"n": 0}

    def _boom(*a, **k):
        called["n"] += 1
        raise AssertionError("get_bearer must not run on the Frigate path")

    monkeypatch.setattr(vikunja_plugin, "get_bearer", _boom)
    req = grpc_servicer.check_request(
        host="frigate.apps.somemissing.info",
        path="/api/other",
        client_cert_pem=trusted_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    added = {h.header.key: h.header.value for h in resp.ok_response.headers}
    assert added["X-Proxy-Secret"] == frigate_secret
    assert called["n"] == 0


def test_is_rfc1918_ipv4_fail_closed(grpc_servicer, check_request):
    """The helper grants the bypass only for parseable RFC1918 IPv4 sources;
    empty, malformed and IPv6 input must all be rejected (fail closed)."""
    from envoy_authz.grpc_service import FRIGATE_HOST, _is_rfc1918_ipv4

    assert _is_rfc1918_ipv4("10.1.2.3")
    assert _is_rfc1918_ipv4("172.16.0.1")
    assert _is_rfc1918_ipv4("192.168.0.1")
    assert not _is_rfc1918_ipv4("")  # unset protobuf field
    assert not _is_rfc1918_ipv4("203.0.113.7")
    assert not _is_rfc1918_ipv4("172.32.0.1")
    assert not _is_rfc1918_ipv4("::1")
    assert not _is_rfc1918_ipv4("not-an-address")

    # End-to-end: an unset source address must not satisfy the bypass.
    req = check_request(host=FRIGATE_HOST, path="/api/metrics")
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED


def test_check_frigate_x_proxy_secret_overwrites_existing_header(
    grpc_servicer, trusted_client_cert_pem, frigate_secret
):
    # Envoy applies OkHttpResponse.headers by `append` alone (see the
    # Authorization test above). `append=true` would leave a client-supplied
    # X-Proxy-Secret ahead of the trusted one.
    req = grpc_servicer.check_request(
        host="frigate.apps.somemissing.info",
        path="/api/other",
        client_cert_pem=trusted_client_cert_pem,
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    injected = [h for h in resp.ok_response.headers if h.header.key == "X-Proxy-Secret"]
    assert injected[0].header.value == frigate_secret
    assert not injected[0].HasField("append")


def test_permitted_passthrough_app_preserves_client_bearer(
    grpc_servicer, email_client_cert_pem
):
    """A permitted app without a provider preserves the client's own token: a
    passthrough host must never get an injected Authorization header."""
    req = grpc_servicer.check_request(
        host="home-assistant.apps.somemissing.info",
        path="/api/",
        client_cert_pem=email_client_cert_pem,
        bearer="the-clients-own-token",
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
    assert [h.header.key for h in resp.ok_response.headers] == []


def test_init_federator_names_the_missing_provider(tmp_path):
    """A renamed providers.yaml key used to die on `NoneType.api_base`, naming
    neither the file nor the key."""
    import pytest

    from envoy_authz.federator import providers
    from envoy_authz.plugins.vikunja import init_federator

    p = tmp_path / "providers.yaml"
    p.write_text(
        "providers:\n"
        "  vikunja-prod:\n"
        '    hosts: ["vikunja.example.com"]\n'
        '    client_id: "vikunja"\n'
        '    client_secret: "s"\n'
        '    redirect_url: "http://localhost:3456/cb"\n'
        '    api_base: "http://localhost:3456"\n'
        '    provider_key: "broker"\n'
    )
    providers.load_providers(str(p))
    with pytest.raises(ValueError) as exc:
        init_federator("vikunja")
    assert "vikunja" in str(exc.value)
    assert "vikunja-prod" in str(exc.value)


def _s256_challenge(verifier: str) -> str:
    import base64
    import hashlib

    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )


def test_check_app_authorize_returns_302_to_the_app_callback(
    grpc_servicer, email_client_cert_pem
):
    """The app's GET /oauth/authorize (a document navigation) must be answered
    with a 302 straight to vikunja-flutter://callback carrying a code — NOT
    hijacked into the browser bootstrap that logs the web frontend in."""
    from urllib.parse import parse_qs, urlparse

    challenge = _s256_challenge("a" * 64)
    path = (
        "/oauth/authorize?response_type=code&client_id=vikunja-flutter"
        "&redirect_uri=vikunja-flutter%3A%2F%2Fcallback"
        f"&code_challenge={challenge}&code_challenge_method=S256&state=xyz"
    )
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path=path,
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == http_status_pb2.StatusCode.Found  # 302
    location = {h.header.key: h.header.value for h in resp.denied_response.headers}[
        "Location"
    ]
    parsed = urlparse(location)
    assert f"{parsed.scheme}://{parsed.netloc}" == "vikunja-flutter://callback"
    query = parse_qs(parsed.query)
    assert query["code"][0]
    assert query["state"] == ["xyz"]


@respx.mock
def test_check_app_token_returns_federated_bearer_as_json(
    grpc_servicer, email_client_cert_pem
):
    """The app's POST /api/v1/oauth/token (body read via with_request_body) must
    return the server-side federated Vikunja bearer as a JSON token response."""
    import json
    from urllib.parse import parse_qs, urlparse

    import jwt as pyjwt

    verifier = "a" * 64
    challenge = _s256_challenge(verifier)

    # 1. Authorize to obtain a subject-bound code (same servicer, same signer).
    apath = (
        "/oauth/authorize?response_type=code&client_id=vikunja-flutter"
        "&redirect_uri=vikunja-flutter%3A%2F%2Fcallback"
        f"&code_challenge={challenge}&code_challenge_method=S256&state=s"
    )
    areq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path=apath,
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    aresp = grpc_servicer.servicer.Check(areq, None)
    location = {h.header.key: h.header.value for h in aresp.denied_response.headers}[
        "Location"
    ]
    code = parse_qs(urlparse(location).query)["code"][0]

    # 2. The token leg federates server-side; mock Vikunja's callback exchange.
    bearer = pyjwt.encode(
        {"id": "1", "exp": int(time.time()) + 600, "type": "access"},
        "test-secret-key",
        algorithm="HS256",
    )
    respx.post("http://localhost:3456/api/v1/auth/openid/broker/callback").mock(
        return_value=httpx.Response(
            200,
            headers={"set-cookie": "vikunja_refresh_token=rt; HttpOnly"},
            json={"token": bearer},
        )
    )

    # 3. Exchange the code. The Vikunja app posts the token request as JSON
    #    (Content-Type: application/json), NOT the RFC 6749 form encoding — this
    #    is the exact shape that reached Vikunja as a 400 before the federator
    #    learned to read a JSON token body.
    payload = json.dumps(
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "client_id": "vikunja-flutter",
            "redirect_uri": "vikunja-flutter://callback",
        }
    )
    treq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        headers={"content-type": "application/json"},
    )
    treq.attributes.request.http.method = "POST"
    treq.attributes.request.http.body = payload
    tresp = grpc_servicer.servicer.Check(treq, None)

    assert tresp.status.code == code_pb2.PERMISSION_DENIED
    assert tresp.denied_response.status.code == http_status_pb2.StatusCode.OK  # 200
    body = json.loads(tresp.denied_response.body)
    assert body["access_token"] == bearer
    assert body["token_type"] == "Bearer"
    assert body["refresh_token"]
    headers = {h.header.key: h.header.value for h in tresp.denied_response.headers}
    assert headers["Cache-Control"] == "no-store"


def test_check_app_authorize_redirect_and_oauth_errors_are_not_cacheable(
    grpc_servicer, email_client_cert_pem
):
    """The 302 carries a live code in Location and the token leg's errors share
    the token response builder; neither may be stored by a cache."""
    import json

    challenge = _s256_challenge("a" * 64)
    areq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path=(
            "/oauth/authorize?response_type=code&client_id=vikunja-flutter"
            "&redirect_uri=vikunja-flutter%3A%2F%2Fcallback"
            f"&code_challenge={challenge}&code_challenge_method=S256&state=s"
        ),
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    aresp = grpc_servicer.servicer.Check(areq, None)
    assert aresp.denied_response.status.code == http_status_pb2.StatusCode.Found
    aheaders = {h.header.key: h.header.value for h in aresp.denied_response.headers}
    assert aheaders["Cache-Control"] == "no-store"

    treq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        headers={"content-type": "application/json"},
    )
    treq.attributes.request.http.method = "POST"
    treq.attributes.request.http.body = json.dumps(
        {
            "grant_type": "refresh_token",
            "refresh_token": "not-a-signed-token",
            "client_id": "vikunja-flutter",
        }
    )
    tresp = grpc_servicer.servicer.Check(treq, None)
    assert json.loads(tresp.denied_response.body)["error"] == "invalid_grant"
    theaders = {h.header.key: h.header.value for h in tresp.denied_response.headers}
    assert theaders["Cache-Control"] == "no-store"


@respx.mock
def test_check_app_token_accepts_form_encoded_body(
    grpc_servicer, email_client_cert_pem
):
    """A standards-compliant (RFC 6749) form-encoded token body must also work,
    so the endpoint is not app-specific in its wire format."""
    import json
    from urllib.parse import parse_qs, urlencode, urlparse

    import jwt as pyjwt

    verifier = "b" * 64
    challenge = _s256_challenge(verifier)
    apath = (
        "/oauth/authorize?response_type=code&client_id=vikunja-flutter"
        "&redirect_uri=vikunja-flutter%3A%2F%2Fcallback"
        f"&code_challenge={challenge}&code_challenge_method=S256&state=s"
    )
    areq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path=apath,
        client_cert_pem=email_client_cert_pem,
        headers={"sec-fetch-dest": "document"},
    )
    location = {
        h.header.key: h.header.value
        for h in grpc_servicer.servicer.Check(areq, None).denied_response.headers
    }["Location"]
    code = parse_qs(urlparse(location).query)["code"][0]

    bearer = pyjwt.encode(
        {"id": "1", "exp": int(time.time()) + 600, "type": "access"},
        "test-secret-key",
        algorithm="HS256",
    )
    respx.post("http://localhost:3456/api/v1/auth/openid/broker/callback").mock(
        return_value=httpx.Response(
            200,
            headers={"set-cookie": "vikunja_refresh_token=rt; HttpOnly"},
            json={"token": bearer},
        )
    )
    form = urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "client_id": "vikunja-flutter",
            "redirect_uri": "vikunja-flutter://callback",
        }
    )
    treq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    treq.attributes.request.http.method = "POST"
    treq.attributes.request.http.body = form
    tresp = grpc_servicer.servicer.Check(treq, None)
    assert tresp.denied_response.status.code == http_status_pb2.StatusCode.OK
    assert json.loads(tresp.denied_response.body)["access_token"] == bearer


def test_check_app_token_answers_malformed_input_with_an_oauth_error(
    grpc_servicer, email_client_cert_pem
):
    """A JSON token body can put any type in any field. That must come back as
    a clean 400 invalid_request — never an unhandled exception aborting the
    Check RPC (the token endpoint parses attacker-shaped input)."""
    import json

    treq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        headers={"content-type": "application/json"},
    )
    treq.attributes.request.http.method = "POST"
    treq.attributes.request.http.body = json.dumps(
        {
            "grant_type": "refresh_token",
            "refresh_token": 12345,
            "client_id": "vikunja-flutter",
        }
    )
    resp = grpc_servicer.servicer.Check(treq, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == http_status_pb2.StatusCode.BadRequest
    assert json.loads(resp.denied_response.body)["error"] == "invalid_request"


def test_check_app_token_unexpected_error_is_a_clean_oauth_error(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    """Even a bug in the grant handlers must surface as an OAuth error response,
    not crash the RPC: fail closed AND well-formed."""
    import json

    from envoy_authz.federator import app_oauth

    def boom(form, subject, mint_session):
        raise TypeError("handler bug reached by malformed input")

    monkeypatch.setattr(app_oauth, "handle_token", boom)
    treq = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        headers={"content-type": "application/json"},
    )
    treq.attributes.request.http.method = "POST"
    treq.attributes.request.http.body = json.dumps(
        {"grant_type": "authorization_code", "client_id": "vikunja-flutter"}
    )
    resp = grpc_servicer.servicer.Check(treq, None)
    assert resp.status.code == code_pb2.PERMISSION_DENIED
    assert resp.denied_response.status.code == http_status_pb2.StatusCode.BadRequest
    assert json.loads(resp.denied_response.body)["error"] == "invalid_request"


def test_check_app_token_post_without_a_body_falls_through(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    """Without `with_request_body` Envoy sends no body: the token POST must not
    be intercepted, falling through to the normal bearer-injection ladder."""
    from envoy_authz.plugins import vikunja as vikunja_plugin

    monkeypatch.setattr(vikunja_plugin, "get_bearer", lambda *a, **k: None)
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        bearer="client-bearer",
    )
    req.attributes.request.http.method = "POST"
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK


def test_check_app_token_post_for_another_client_falls_through(
    grpc_servicer, email_client_cert_pem, monkeypatch
):
    """A token POST whose body names a different client_id is not the app's
    request and must fall through untouched."""
    from urllib.parse import urlencode

    from envoy_authz.plugins import vikunja as vikunja_plugin

    monkeypatch.setattr(vikunja_plugin, "get_bearer", lambda *a, **k: None)
    req = grpc_servicer.check_request(
        host="vikunja.example.com",
        path="/api/v1/oauth/token",
        client_cert_pem=email_client_cert_pem,
        bearer="client-bearer",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    req.attributes.request.http.method = "POST"
    req.attributes.request.http.body = urlencode(
        {"grant_type": "authorization_code", "client_id": "someone-else"}
    )
    resp = grpc_servicer.servicer.Check(req, None)
    assert resp.status.code == code_pb2.OK
