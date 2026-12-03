from fastapi.testclient import TestClient


def test_csrf_protection_across_sessions(client: TestClient):
    """CSRF-01 s.d. CSRF-05: Validasi token CSRF, isolasi antar sesi, dan endpoint GET."""
    client.post("/api/v1/setup", json={"username": "owner_mika", "password": "StrongPassword123!"})

    login_a = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    sid_a = client.cookies.get("session_id")
    csrf_a = login_a.json()["csrf_token"]

    client.cookies.clear()
    login_b = client.post("/api/v1/login", json={"username": "owner_mika", "password": "StrongPassword123!"})
    csrf_b = login_b.json()["csrf_token"]

    client.cookies.set("session_id", sid_a)

    # CSRF-05: GET read-only tidak membutuhkan CSRF token
    assert client.get("/api/v1/memory").status_code == 200

    # CSRF-01: POST tanpa CSRF token -> 403
    assert client.post("/api/v1/memory", json={"content": "Test 1", "scope": "short_term"}).status_code == 403

    # CSRF-02: POST dengan token palsu -> 403
    assert (
        client.post(
            "/api/v1/memory",
            json={"content": "Test 2", "scope": "short_term"},
            headers={"X-CSRF-Token": "invalid-csrf-token"},
        ).status_code
        == 403
    )

    # CSRF-04: Token milik Sesi B dipakai di Sesi A -> 403
    assert (
        client.post(
            "/api/v1/memory",
            json={"content": "Test 3", "scope": "short_term"},
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 403
    )

    # CSRF-03: POST dengan token sah milik Sesi A -> 201
    assert (
        client.post(
            "/api/v1/memory",
            json={"content": "Catatan valid dengan CSRF", "scope": "short_term"},
            headers={"X-CSRF-Token": csrf_a},
        ).status_code
        == 201
    )