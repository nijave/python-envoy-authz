from fastapi.testclient import TestClient

from envoy_authz.http_app import create_app


def test_healthz_returns_ok():
    client = TestClient(create_app())
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_app_returns_distinct_instances():
    assert create_app() is not create_app()


def test_docs_and_schema_endpoints_disabled():
    """Docs/schema endpoints are disabled (security finding 7: no need to
    expose API introspection on an auth proxy reachable from the LAN)."""
    client = TestClient(create_app())
    for url in ("/docs", "/redoc", "/openapi.json"):
        resp = client.get(url)
        assert resp.status_code == 404, url
