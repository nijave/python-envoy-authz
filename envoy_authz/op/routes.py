"""OP HTTP routes (FastAPI APIRouter). Ported from app/idp/routes.py.

No /oauth/authorize route — the federator mints codes directly. Discovery still
advertises authorization_endpoint for provider-metadata compatibility.
"""

import json
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request

from . import keys, runtime
from . import server as op_server

# Hard cap on request bodies read by OP routes. These endpoints only expect
# small form/JSON payloads (token grants, userinfo); a large body is abuse or
# misconfiguration, and buffering it unbounded can OOM the 256Mi container.
MAX_REQUEST_BODY_BYTES = 16 * 1024

router = APIRouter()


async def _read_body_capped(request: Request) -> bytes | None:
    """Read the request body under ``MAX_REQUEST_BODY_BYTES``, else ``None``.

    Two layers: reject a declared oversized Content-Length before buffering
    anything, then stream chunks with a running byte cap so a body sent
    chunked or with a misleading Content-Length is still bounded.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_REQUEST_BODY_BYTES:
                return None
        except ValueError:
            return None
    received = 0
    chunks: list[bytes] = []
    async for chunk in request.stream():
        received += len(chunk)
        if received > MAX_REQUEST_BODY_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _body_too_large() -> HTTPException:
    return HTTPException(
        status_code=413,
        detail="request body too large",
    )


@router.get("/.well-known/openid-configuration")
async def discovery():
    issuer = runtime.issuer()
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "userinfo_endpoint": f"{issuer}/oauth/userinfo",
        "jwks_uri": f"{issuer}/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "code_challenge_methods_supported": ["plain", "S256"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
        ],
    }


@router.get("/jwks.json")
async def jwks():
    return keys.public_jwks_dict()


def _parse_form(body: bytes) -> dict:
    """Parse an application/x-www-form-urlencoded body into a flat dict.

    OAuth2 token requests are always form-urlencoded; parsing the raw body
    directly avoids the python-multipart dependency Starlette's
    ``request.form()`` requires. An undecodable body is treated as an empty
    (invalid) request rather than surfacing a 500.
    """
    try:
        parsed = parse_qs(body.decode("utf-8"), keep_blank_values=True)
    except ValueError:
        return {}
    return {k: v[0] for k, v in parsed.items()}


@router.post("/oauth/token")
async def issue_token(request: Request):
    body = await _read_body_capped(request)
    if body is None:
        raise _body_too_large()
    data = _parse_form(body)
    return op_server.server.create_token_response((request, data))


@router.api_route("/oauth/userinfo", methods=["GET", "POST"])
async def userinfo(request: Request):
    if request.method == "POST":
        raw = await _read_body_capped(request)
        if raw is None:
            raise _body_too_large()
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            data = {}
        if not isinstance(data, dict):
            data = {}
    else:
        data = dict(request.query_params)
    return op_server.server.create_endpoint_response("userinfo", (request, data))
