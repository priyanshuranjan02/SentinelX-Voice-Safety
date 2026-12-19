from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.main import add_configured_cors


def _client(origins):
    app = FastAPI()
    add_configured_cors(app, origins)

    @app.get("/health/live")
    def live():
        return {"status": "alive"}

    return TestClient(app)


def test_cors_allows_only_configured_exact_origin():
    with _client(["http://localhost:5173"]) as client:
        allowed = client.get("/health/live", headers={"Origin": "http://localhost:5173"})
        denied = client.get("/health/live", headers={"Origin": "http://localhost:5174"})
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert allowed.headers["access-control-allow-credentials"] == "true"
    assert "access-control-allow-origin" not in denied.headers


def test_cors_preflight_allows_expected_api_headers_and_methods():
    with _client(["http://localhost:5173"]) as client:
        response = client.options(
            "/api/v1/incidents",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization,x-tenant-id",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "GET" in response.headers["access-control-allow-methods"]
    assert response.headers["access-control-allow-credentials"] == "true"


def test_cors_defaults_to_no_origins_and_rejects_wildcards():
    assert Settings().allowed_origin_list == []
    try:
        Settings(allowed_origins="*")
    except ValueError as exc:
        assert "wildcards" in str(exc)
    else:
        raise AssertionError("wildcard CORS origin accepted")
