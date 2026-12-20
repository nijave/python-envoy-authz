import pytest
from authlib.common.security import generate_token
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey

from envoy_authz.federator.store import create_authorization_code
from envoy_authz.op import keys
from envoy_authz.op.routes import MAX_REQUEST_BODY_BYTES
from tests.conftest import OP_TEST_ISSUER


def _vikunja():
    from envoy_authz.federator.providers import get_provider

    return get_provider("vikunja")


def test_discovery_document_shape(op_client):
    resp = op_client.get("/.well-known/openid-configuration")
    assert resp.status_code == 200
    body = resp.json()
    issuer = OP_TEST_ISSUER
    assert body["issuer"] == issuer
    assert body["token_endpoint"] == f"{issuer}/oauth/token"
    assert body["userinfo_endpoint"] == f"{issuer}/oauth/userinfo"
    assert body["jwks_uri"] == f"{issuer}/jwks.json"
    assert body["id_token_signing_alg_values_supported"] == ["RS256"]
    assert "S256" in body["code_challenge_methods_supported"]
    assert body["subject_types_supported"] == ["public"]


def test_jwks_endpoint_exposes_signing_key(op_client):
    resp = op_client.get("/jwks.json")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["keys"]) == 1
    assert body["keys"][0]["kid"] == keys.kid
    assert body["keys"][0]["kty"] == "RSA"


def _mint_code(nonce=None, code_challenge=None, code_challenge_method=None):
    code = create_authorization_code(
        client_id=_vikunja().client_id,
        redirect_uri=_vikunja().redirect_url,
        scope="openid profile email",
        user_id="abc123",
        email="alice@example.com",
        name="Alice",
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    return code


def _exchange(op_client, code, code_verifier=None):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": _vikunja().redirect_url,
        "client_id": _vikunja().client_id,
        "client_secret": _vikunja().client_secret,
    }
    if code_verifier is not None:
        data["code_verifier"] = code_verifier
    return op_client.post("/oauth/token", data=data)


def test_authorization_code_flow_issues_id_token(op_client):
    code = _mint_code(nonce="n1")
    resp = _exchange(op_client, code)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "access_token" in body and "id_token" in body

    pub = keys.public_jwks_dict()["keys"][0]
    pub_ks = KeySet([RSAKey.import_key({k: pub[k] for k in ("kty", "n", "e", "kid")})])
    claims = jwt.decode(body["id_token"], pub_ks, ["RS256"]).claims
    assert claims["iss"] == OP_TEST_ISSUER
    assert claims["aud"] == [_vikunja().client_id]
    assert claims["sub"] == "abc123"
    assert claims["nonce"] == "n1"
    assert claims["email"] == "alice@example.com"


def test_userinfo_with_bearer_token(op_client):
    code = _mint_code()
    body = _exchange(op_client, code).json()
    resp = op_client.get(
        "/oauth/userinfo",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert resp.status_code == 200, resp.text
    info = resp.json()
    assert info["sub"] == "abc123"
    assert info["email"] == "alice@example.com"


def test_userinfo_validates_token_issued_by_another_replica(op_client):
    """The production multi-replica failure: /oauth/token issues on replica A,
    Vikunja's follow-up /oauth/userinfo lands on replica B. With opaque tokens
    in a per-replica dict, B returned 401 invalid_token and Vikunja 500'd the
    openid callback. Stateless tokens validate on any replica."""
    code = _mint_code()
    body = _exchange(op_client, code).json()

    # Replica B: fresh in-memory state, never ran save_token for this token.
    from envoy_authz.federator import store

    store._reset()
    store.seed()

    resp = op_client.get(
        "/oauth/userinfo",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["sub"] == "abc123"


def test_refresh_token_rotates_and_survives_replica_change(op_client):
    """Refresh works on a replica that never saw the token issued, and rotation
    yields a distinct token. Because stateless tokens cannot be revoked
    server-side, the old token stays valid until its TTL (accepted HA tradeoff,
    same posture as the native-app refresh token)."""
    code = _mint_code()
    body = _exchange(op_client, code).json()
    refresh = body.get("refresh_token")
    assert refresh

    def _refresh(token):
        return op_client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": token,
                "client_id": _vikunja().client_id,
                "client_secret": _vikunja().client_secret,
            },
        )

    # Simulate the refresh landing on a different replica (fresh in-memory state).
    from envoy_authz.federator import store

    store._reset()
    store.seed()

    resp = _refresh(refresh)
    assert resp.status_code == 200, resp.text
    new_body = resp.json()
    assert "access_token" in new_body
    new_refresh = new_body.get("refresh_token")
    assert new_refresh and new_refresh != refresh

    # No server-side revocation for stateless tokens: the old refresh still works.
    replay = _refresh(refresh)
    assert replay.status_code == 200, replay.text


def test_pkce_positive_verifier_matches_challenge(op_client):
    verifier = generate_token(48)
    code = _mint_code(
        code_challenge=create_s256_code_challenge(verifier),
        code_challenge_method="S256",
    )
    resp = _exchange(op_client, code, verifier)
    assert resp.status_code == 200
    assert "id_token" in resp.json()


def test_pkce_negative_wrong_verifier_rejected(op_client):
    verifier = generate_token(48)
    code = _mint_code(
        code_challenge=create_s256_code_challenge(verifier),
        code_challenge_method="S256",
    )
    wrong = generate_token(48)
    assert wrong != verifier
    resp = _exchange(op_client, code, wrong)
    assert resp.status_code >= 400
    assert resp.json().get("error") == "invalid_grant"


def test_pkce_negative_missing_verifier_rejected(op_client):
    verifier = generate_token(48)
    code = _mint_code(
        code_challenge=create_s256_code_challenge(verifier),
        code_challenge_method="S256",
    )
    resp = _exchange(op_client, code, None)
    assert resp.status_code >= 400
    assert "error" in resp.json()


def test_oversized_token_body_rejected_with_413_declared(op_client):
    """A declared oversized Content-Length is rejected before buffering the
    body (security finding 7: unbounded bodies could OOM the container)."""
    big = b"grant_type=authorization_code&" + b"a" * (MAX_REQUEST_BODY_BYTES + 1)
    resp = op_client.post(
        "/oauth/token",
        content=big,
        headers={"Content-Length": str(len(big))},
    )
    assert resp.status_code == 413


def test_oversized_token_body_rejected_with_413_misleading_length(op_client):
    """A body streamed with a misleading (small) Content-Length is still
    caught by the running byte cap, not just the header check."""
    big = b"grant_type=authorization_code&" + b"a" * (MAX_REQUEST_BODY_BYTES + 1)
    resp = op_client.post(
        "/oauth/token",
        content=big,
        headers={"Content-Length": "5"},
    )
    assert resp.status_code == 413


@pytest.mark.parametrize("declared", ["abc", "-1", "+5", "1_0"])
def test_malformed_content_length_rejected_with_400(op_client, declared):
    """A malformed Content-Length is a bad request, not an oversized one.
    int() alone would accept the signed and underscored forms."""
    resp = op_client.post(
        "/oauth/token",
        content=b"grant_type=authorization_code",
        headers={"Content-Length": declared},
    )
    assert resp.status_code == 400


def test_oversigned_userinfo_body_rejected_with_413(op_client):
    resp = op_client.post(
        "/oauth/userinfo",
        content=b"{" + b"a" * (MAX_REQUEST_BODY_BYTES + 1),
        headers={"Content-Length": str(MAX_REQUEST_BODY_BYTES + 1 + 1)},
    )
    assert resp.status_code == 413


def test_token_body_malformed_utf8_does_not_500(op_client):
    resp = op_client.post(
        "/oauth/token",
        content=b"\xff\xfe grant_type=authorization_code",
    )
    assert resp.status_code < 500


def test_userinfo_post_non_dict_json_does_not_500(op_client):
    code = _mint_code()
    body = _exchange(op_client, code).json()
    for payload in ("[1, 2, 3]", '"just a string"', "42", "{invalid json"):
        resp = op_client.post(
            "/oauth/userinfo",
            content=payload,
            headers={
                "Authorization": f"Bearer {body['access_token']}",
                "Content-Type": "application/json",
            },
        )
        assert resp.status_code < 500, (payload, resp.status_code)


def test_userinfo_post_with_json_dict_works(op_client):
    code = _mint_code()
    body = _exchange(op_client, code).json()
    resp = op_client.post(
        "/oauth/userinfo",
        content=b"{}",
        headers={
            "Authorization": f"Bearer {body['access_token']}",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 200, resp.text
    info = resp.json()
    assert info["sub"] == "abc123"
    assert info["email"] == "alice@example.com"


def test_small_token_request_within_cap_still_works(op_client):
    code = _mint_code()
    resp = _exchange(op_client, code)
    assert resp.status_code == 200, resp.text
    assert "id_token" in resp.json()
