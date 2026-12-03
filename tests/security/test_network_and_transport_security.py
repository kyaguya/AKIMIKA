from fastapi import APIRouter
from fastapi.testclient import TestClient
import pytest
from app.core import config as config_module
from app.core.transport_guard import MAX_REQUEST_BODY_BYTES, SlidingWindowRateLimiter, TransportSecurityMiddleware
from app.main import create_app, get_server_runtime_config


def test_net_01_server_binding_and_timeout_config(monkeypatch):
    """NET-01 & NET-06: Runtime config terikat pada localhost dan memiliki batas timeout koneksi."""
    cfg = get_server_runtime_config()
    assert cfg["host"] in {"127.0.0.1", "localhost"}
    assert cfg["timeout_keep_alive"] <= 15
    assert cfg["limit_concurrency"] >= 1


def test_net_02_host_header_and_dns_rebinding_blocked(client):
    """NET-02: Host header tidak sah / DNS rebinding ditolak oleh HostGuard dengan 403."""
    res_evil = client.get("/api/v1/health", headers={"Host": "evil.attacker.local"})
    assert res_evil.status_code == 403

    res_empty = client.get("/api/v1/health", headers={"Host": ""})
    assert res_empty.status_code == 403

    res_ok = client.get("/api/v1/health", headers={"Host": "127.0.0.1:8000"})
    assert res_ok.status_code == 200


def test_net_03_cors_allowlist_and_wildcard_rejected(monkeypatch):
    """NET-03: Origin di luar allowlist tidak mendapat header CORS dan wildcard ditolak."""
    monkeypatch.setattr(config_module.settings, "cors_origins", ["http://localhost:3000"])
    app = create_app(skip_init_db=True)
    with TestClient(app) as c:
        ok = c.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"

        blocked = c.options(
            "/api/v1/health",
            headers={
                "Origin": "https://attacker.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in blocked.headers

    monkeypatch.setattr(config_module.settings, "cors_origins", ["*"])
    with pytest.raises(ValueError, match="Wildcard"):
        create_app(skip_init_db=True)


def test_net_04_05_08_method_content_type_and_body_size_limits(client):
    """NET-04, NET-05 & NET-08: HTTP method ilegal (405), non-JSON (415), dan body raksasa (413) ditolak."""
    # NET-04: HTTP method tidak diizinkan
    res_method = client.delete("/api/v1/health")
    assert res_method.status_code == 405

    # NET-04: Content-Type non-JSON pada POST API ditolak
    res_ct = client.post(
        "/api/v1/login",
        content='{"username":"admin","password":"password123"}',
        headers={"Content-Type": "text/plain"},
    )
    assert res_ct.status_code == 415

    # NET-05 & NET-08: Request body melebihi MAX_REQUEST_BODY_BYTES ditolak sebelum parsing
    huge_payload = '{"username":"admin","password":"' + ("x" * (MAX_REQUEST_BODY_BYTES + 100)) + '"}'
    res_big = client.post(
        "/api/v1/login",
        content=huge_payload,
        headers={"Content-Type": "application/json"},
    )
    assert res_big.status_code == 413


def test_net_07_sensitive_endpoint_rate_limiting(isolated_env):
    """NET-07: Endpoint sensitif memblokir lonjakan request dengan status 429."""
    from app.db.connection import get_db

    limiter = SlidingWindowRateLimiter()
    app = create_app(skip_init_db=True)

    def override_get_db():
        yield from get_db(isolated_env["db_path"])

    app.dependency_overrides[get_db] = override_get_db
    # Ganti rate limiter pada middleware ke instance terisolasi
    for mw in app.user_middleware:
        if mw.cls is TransportSecurityMiddleware:
            mw.kwargs["rate_limiter"] = limiter

    with TestClient(app) as c:
        statuses = [
            c.post("/api/v1/setup", json={"username": "admin", "password": "StrongPassword123"})
            for _ in range(7)
        ]
        code_list = [r.status_code for r in statuses]
        assert 429 in code_list


def test_net_09_unhandled_error_does_not_leak_internal_details():
    """NET-09: Unhandled exception mengembalikan 500 generik tanpa stack trace atau secret."""
    app = create_app(skip_init_db=True)
    boom_router = APIRouter()

    @boom_router.get("/api/v1/boom")
    def trigger_boom():
        raise RuntimeError("SECRET_DB_INTERNAL_PATH=/var/lib/mika/secret.db")

    app.include_router(boom_router)

    with TestClient(app, raise_server_exceptions=False) as c:
        res = c.get("/api/v1/boom")
        assert res.status_code == 500
        assert "SECRET_DB_INTERNAL_PATH" not in res.text
        assert res.json()["detail"] == "Terjadi kesalahan internal pada server."


def test_net_10_11_12_security_headers_and_admin_endpoints_protection(client, monkeypatch):
    """NET-10, NET-11 & NET-12: Security headers lengkap, /docs nonaktif di prod, dan /me wajib auth."""
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["Referrer-Policy"] == "no-referrer"
    assert "Permissions-Policy" in res.headers
    assert "default-src 'none'" in res.headers["Content-Security-Policy"]

    # NET-11: Endpoint administratif/akun tanpa sesi ditolak (401)
    unauth_me = client.get("/api/v1/me")
    assert unauth_me.status_code == 401

    # Docs Swagger nonaktif saat bukan dev
    monkeypatch.setattr(config_module.settings, "env", "prod")
    monkeypatch.setattr(config_module.settings, "https_enabled", True)
    prod_app = create_app(skip_init_db=True)
    with TestClient(prod_app) as prod_client:
        docs_res = prod_client.get("/docs")
        assert docs_res.status_code == 404
        health_prod = prod_client.get("/api/v1/health")
        assert "Strict-Transport-Security" in health_prod.headers