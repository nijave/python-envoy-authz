"""Vikunja federation plugin: OAuth, browser bootstrap, callbacks and bearer."""

import json
import logging
import urllib.parse

import httpx
from envoy.config.core.v3.base_pb2 import HeaderValue, HeaderValueOption
from envoy.service.auth.v3 import external_auth_pb2
from envoy.type.v3 import http_status_pb2
from google.rpc import code_pb2, status_pb2

from envoy_authz.config import Config
from envoy_authz.federator import app_oauth
from envoy_authz.federator.browser_bootstrap import (
    frontend_oidc_path,
    is_document_navigation,
    new_state,
    render_bootstrap_html,
)
from envoy_authz.federator.providers import (
    PROVIDERS,
    get_provider,
    provider_for_host,
)
from envoy_authz.federator.session import CachedSession, SessionCache, get_bearer
from envoy_authz.federator.store import create_authorization_code
from envoy_authz.federator.subject import MissingUidError, Subject, derive_subject
from envoy_authz.federator.vikunja import DownstreamError, VikunjaClient, callback_path
from envoy_authz.plugins.api import RequestContext
from envoy_authz.responses import forbidden, ok

logger = logging.getLogger(__name__)

# Federation is OPT-IN (see config.Settings.federation): when it is not
# configured the lifespan never calls init_federator, these stay None, and
# startup rejects any `vikunja` plugin, so every allowed request dispatches a
# non-federated plugin (passthrough or Frigate proxy secret). That is a
# deliberate, logged configuration state, not a fallback for a half-wired
# federator.
_vikunja: VikunjaClient | None = None
_SESSIONS: SessionCache | None = None

# The nested federation callback (us -> Vikunja -> back into our own /oauth/token
# for the code exchange, JWKS fetch and userinfo call) needs more headroom than
# httpx's 5s default, but must stay under the auth-code TTL so a timeout is not
# reported while Vikunja is still completing the exchange.
_VIKUNJA_TIMEOUT_SECONDS = 15.0


def init_federator(provider_name: str) -> None:
    """Build the Vikunja client + session cache and assign the module globals.

    Called once at startup (lifespan) after providers are loaded. Safe to call
    again: the prior httpx client is closed and the cache replaced.
    """
    global _vikunja, _SESSIONS

    provider = get_provider(provider_name)
    if provider is None:
        # Name the file and the key: an AttributeError on `provider.api_base`
        # here names neither, and this is a startup-only failure.
        raise ValueError(
            f"provider {provider_name!r} is not defined in the providers file "
            f"(found: {sorted(PROVIDERS) or 'none'})"
        )
    # Validate BEFORE closing: raising after the close would leave _vikunja
    # holding an already-closed httpx client.
    if _vikunja is not None:
        _vikunja._client.close()  # release the prior pool on re-init
    _vikunja = VikunjaClient(
        provider,
        httpx.Client(base_url=provider.api_base, timeout=_VIKUNJA_TIMEOUT_SECONDS),
    )
    _SESSIONS = SessionCache(margin=60.0)


def teardown_federator() -> None:
    """Release the federator's httpx pool + session cache, if wired."""
    global _vikunja, _SESSIONS

    if _vikunja is not None:
        _vikunja._client.close()
        _vikunja = None
    if _SESSIONS is not None:
        _SESSIONS.clear()
        _SESSIONS = None


def _extract_bearer(headers: dict) -> str | None:
    """Pull the incoming `Authorization: Bearer <token>` off the request headers,
    if present. Returns the stripped token, or None."""
    auth = headers.get("authorization", "")
    if auth.startswith("Bearer "):
        return auth[len("Bearer ") :].strip() or None
    return None


def _deny(retryable: bool):
    """Federation-failure deny shape. 503 for retryable (Vikunja unreachable/5xx)
    so clients can retry; 401 for terminal (4xx). Both keep PERMISSION_DENIED at
    the gRPC status and the existing `{"error": "Unauthorized"}` body.
    """
    code = (
        http_status_pb2.StatusCode.ServiceUnavailable
        if retryable
        else http_status_pb2.StatusCode.Unauthorized
    )
    return external_auth_pb2.CheckResponse(
        status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
        denied_response=external_auth_pb2.DeniedHttpResponse(
            status=http_status_pb2.HttpStatus(code=code),
            body='{"error": "Unauthorized"}',
        ),
    )


class VikunjaPlugin:
    requires_certificate = True

    def validate_binding(self, host: str, config: Config) -> None:
        provider = get_provider("vikunja")
        if (
            not config.settings.federation()
            or _vikunja is None
            or _SESSIONS is None
            or provider is None
            or provider_for_host(host) is not provider
        ):
            raise ValueError("unbound federation destination")

    def handle(self, context: RequestContext) -> external_auth_pb2.CheckResponse:
        """The authorized `vikunja` plugin: the existing OAuth,
        browser-bootstrap, callback and bearer logic, reachable only after a
        Cedar allow. Downstream credential failures keep their 401/503 shapes.
        """
        request = context.request
        client_cert = context.client_cert
        identity = context.identity
        headers = context.headers
        path = context.path
        provider = get_provider("vikunja")
        if (
            client_cert is None
            or provider is None
            or _vikunja is None
            or _SESSIONS is None
        ):
            return forbidden()
        return_headers: list[HeaderValueOption] = []
        try:
            # identity may be None here if the best-effort parse above
            # failed; derive_subject would then re-parse the same cert
            # unprotected, so failures must not escape this block and
            # crash the RPC (parsing must never affect the decision).
            subject = derive_subject(client_cert, identity)
        except MissingUidError:
            # Policy, not an error: a cert with no uid is not
            # provisionable (keying on its per-device CN would fork the
            # user), so reject it without a stack trace.
            logger.warning("denied-no-uid: client cert has no uid (USER_ID)")
            return _deny(retryable=False)
        except Exception:
            logger.exception("Failed to derive subject for federation")
            return _deny(retryable=False)

        # Envoy's request.path includes the query string (Vikunja's
        # callback is always hit as .../broker?code=...&state=...), so
        # comparing the raw path against a bare route never matches.
        path_no_query = path.split("?", 1)[0]

        # The native app's OAuth flow (federator.app_oauth), served
        # entirely here so the client never sees Vikunja's OIDC dance:
        # GET /oauth/authorize -> 302 to the app's redirect_uri with a
        # subject-bound PKCE code; POST .../oauth/token -> the federated
        # Vikunja bearer as JSON. Checked before the browser-bootstrap
        # branch below, since the authorize GET is itself a document
        # navigation that branch would otherwise hijack.
        app_response = self._maybe_app_oauth(request, path_no_query, subject)
        if app_response is not None:
            return app_response

        if path_no_query in (
            frontend_oidc_path(provider),
            callback_path(provider),
        ):
            # Vikunja's own OIDC machinery: the callback page the
            # bootstrap script below navigates to, and the backend
            # call that page makes to redeem the code. Neither needs
            # (or should get) an injected bearer, and intercepting
            # either would break the exchange rather than complete it.
            logger.info("allowed-through-oidc-path sub=%s", subject.sub)
        elif is_document_navigation(headers):
            # A real address-bar/link navigation, not an API/XHR call.
            # The Authorization header the ladder below injects is only
            # ever visible to Vikunja's *backend* — never to the
            # browser's own JS — so a browser hitting this host
            # directly would still fall through to Vikunja's own
            # client-side OIDC login, which this federator's OP has no
            # /oauth/authorize to answer (op/routes.py: codes are
            # minted server-to-server only). Do what clicking
            # Vikunja's "Login" button would have done instead: mint a
            # code, then deny with a page that stores `state` and
            # navigates to the callback exactly as that button would
            # — Envoy sends `denied_response` straight to the browser
            # without ever proxying this hit to Vikunja.
            if not subject.email:
                logger.warning(
                    "cannot bootstrap sub=%s: client cert has no email "
                    "(rfc822Name SAN)",
                    subject.sub,
                )
                return _deny(retryable=False)
            code = create_authorization_code(
                client_id=provider.client_id,
                redirect_uri=provider.redirect_url,
                scope=provider.scope,
                user_id=subject.sub,
                email=subject.email,
                name=subject.name,
                nonce=None,
            )
            logger.info("bootstrap-redirect sub=%s", subject.sub)
            return external_auth_pb2.CheckResponse(
                status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
                denied_response=external_auth_pb2.DeniedHttpResponse(
                    status=http_status_pb2.HttpStatus(
                        code=http_status_pb2.StatusCode.OK
                    ),
                    headers=[
                        HeaderValueOption(
                            header=HeaderValue(
                                key="Content-Type",
                                value="text/html; charset=utf-8",
                            ),
                        ),
                        # The embedded code is single-use and short-
                        # lived: never let the browser cache or a
                        # service worker replay a stale page.
                        HeaderValueOption(
                            header=HeaderValue(
                                key="Cache-Control",
                                value="no-store",
                            ),
                        ),
                    ],
                    body=render_bootstrap_html(
                        redirect_path=frontend_oidc_path(provider),
                        code=code,
                        state=new_state(),
                    ),
                ),
            )
        else:
            incoming_bearer = _extract_bearer(headers)
            try:
                upstream = get_bearer(subject, incoming_bearer, _vikunja, _SESSIONS)
            except DownstreamError as exc:
                logger.warning("denied-federation-failure sub=%s", subject.sub)
                return _deny(exc.retryable)
            if upstream is not None:
                # OVERWRITE_IF_EXISTS_OR_ADD with `append` unset: the
                # injected bearer must replace, not append to, any
                # client-supplied Authorization header (PR #80).
                return_headers.append(
                    HeaderValueOption(
                        append_action=HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD,
                        header=HeaderValue(
                            key="Authorization",
                            value=f"Bearer {upstream}",
                        ),
                    )
                )
                logger.info("injected-bearer sub=%s", subject.sub)
            else:
                logger.info("allowed-through-client-bearer sub=%s", subject.sub)

        return ok(return_headers)

    def _maybe_app_oauth(self, request, path_no_query: str, subject: Subject):
        """Serve the native app's OAuth authorize/token legs, or return None if
        this request is neither (so Check falls through to normal federation).

        Both legs are answered with an Envoy `denied_response`, so the request
        never reaches Vikunja: the app sees only its own redirect and tokens.
        """
        http = request.attributes.request.http
        query = urllib.parse.parse_qs(http.path.partition("?")[2])
        if app_oauth.is_app_authorize(path_no_query, query):
            return self._app_authorize(query, subject)
        if http.method == "POST" and path_no_query.endswith(
            app_oauth.TOKEN_PATH_SUFFIX
        ):
            form = _parse_token_body(http)
            if app_oauth.is_app_token(path_no_query, form):
                return self._app_token(form, subject)
        return None

    def _app_authorize(self, query, subject: Subject):
        try:
            location = app_oauth.build_authorize_location(query, subject)
        except app_oauth.AppOAuthError as exc:
            logger.info(
                "app-authorize-rejected sub=%s error=%s", subject.sub, exc.error
            )
            return _oauth_error(exc)
        logger.info("app-authorize-redirect sub=%s", subject.sub)
        return external_auth_pb2.CheckResponse(
            status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
            denied_response=external_auth_pb2.DeniedHttpResponse(
                status=http_status_pb2.HttpStatus(
                    code=http_status_pb2.StatusCode.Found  # 302
                ),
                headers=[
                    HeaderValueOption(
                        header=HeaderValue(key="Location", value=location),
                    ),
                    # The Location carries a live authorization code.
                    HeaderValueOption(
                        header=HeaderValue(key="Cache-Control", value="no-store"),
                    ),
                ],
            ),
        )

    def _app_token(self, form, subject: Subject):
        def mint_session(subj: Subject):
            # Federate fresh and cache it, so the app's subsequent /api/v1 calls
            # reuse this session through the get_bearer ladder.
            session = _vikunja.federate(subj)
            _SESSIONS.put(
                subj.sub,
                CachedSession(
                    bearer=session.bearer,
                    refresh_cookie=session.refresh_cookie,
                    exp=session.exp,
                    user_id=session.user_id,
                ),
            )
            return session

        try:
            body = app_oauth.handle_token(form, subject, mint_session)
        except app_oauth.AppOAuthError as exc:
            logger.info("app-token-rejected sub=%s error=%s", subject.sub, exc.error)
            return _oauth_error(exc)
        except DownstreamError as exc:
            logger.warning("app-token-federation-failure sub=%s", subject.sub)
            return _deny(exc.retryable)
        except Exception:
            # The token endpoint parses attacker-shaped input; anything the
            # grant handlers did not expect must still come back as a clean
            # OAuth error, never abort the Check RPC with a stack trace.
            logger.exception("app-token-unhandled-error sub=%s", subject.sub)
            return _oauth_error(
                app_oauth.AppOAuthError("invalid_request", "malformed token request")
            )
        return _json_response(http_status_pb2.StatusCode.OK, body)


def _request_body(http) -> str:
    """The request body Envoy forwards when the ext_authz filter is configured
    with `with_request_body`. Empty when it is not — the app OAuth token leg is
    then simply not matched and the request falls through untouched."""
    if http.body:
        return http.body
    raw = http.raw_body
    return raw.decode("utf-8", "replace") if raw else ""


def _parse_token_body(http) -> dict:
    """Parse the token POST body into a flat param dict.

    The Vikunja app posts the token request as JSON (`postUnauthenticated` sets
    Content-Type: application/json), not the RFC 6749 form encoding — so honour
    the Content-Type: JSON when it says so, form-encoding otherwise (which also
    covers a standards-compliant client). A body that does not parse yields an
    empty dict, so the request simply falls through to normal federation."""
    body = _request_body(http)
    if not body:
        return {}
    content_type = http.headers.get("content-type", "")
    if "application/json" in content_type:
        try:
            parsed = json.loads(body)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return urllib.parse.parse_qs(body)


def _json_response(status_code, obj: dict):
    """A `denied_response` carrying a JSON body straight to the client (Envoy
    does not proxy upstream). Used for both the token success (200) and OAuth
    errors; the gRPC status stays PERMISSION_DENIED so Envoy uses it."""
    return external_auth_pb2.CheckResponse(
        status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
        denied_response=external_auth_pb2.DeniedHttpResponse(
            status=http_status_pb2.HttpStatus(code=status_code),
            headers=[
                HeaderValueOption(
                    header=HeaderValue(key="Content-Type", value="application/json"),
                ),
                # RFC 6749 5.1: token responses must not be cached.
                HeaderValueOption(
                    header=HeaderValue(key="Cache-Control", value="no-store"),
                ),
            ],
            body=json.dumps(obj),
        ),
    )


def _oauth_error(exc: app_oauth.AppOAuthError):
    return _json_response(
        exc.status, {"error": exc.error, "error_description": exc.description}
    )
