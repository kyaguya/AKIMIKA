REQUIRED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
    "content-security-policy": (
        "default-src 'none'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    ),
}


def test_health_endpoint_and_security_headers(client):
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    for header, expected_value in REQUIRED_HEADERS.items():
        assert res.headers.get(header) == expected_value


def test_security_headers_persist_on_404(client):
    res = client.get("/halaman-ngawur-tidak-ada")
    assert res.status_code == 404

    for header, expected_value in REQUIRED_HEADERS.items():
        assert res.headers.get(header) == expected_value