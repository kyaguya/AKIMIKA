from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post("/api/v1/setup", json={"username": "raja_test", "password": "StrongPassword123!"})
    res = client.post("/api/v1/login", json={"username": "raja_test", "password": "StrongPassword123!"})
    assert res.status_code == 200
    return {"X-CSRF-Token": res.json()["csrf_token"]}


def test_tasks_finance_and_daily_briefing_flow(client: TestClient):
    headers = _auth_headers(client)

    # 1. Buat tugas kuliah RKS
    t_res = client.post(
        "/api/v1/tasks",
        json={
            "title": "Laporan Praktikum Keamanan Jaringan",
            "course": "RKS",
            "priority": "high",
            "due_at": "2026-12-10T23:59:00+00:00",
        },
        headers=headers,
    )
    assert t_res.status_code == 201
    task_id = t_res.json()["id"]

    # 2. Catat pemasukan & pengeluaran F&B
    inc_res = client.post(
        "/api/v1/finance",
        json={"transaction_type": "income", "amount": 500000, "category": "Gaji F&B", "note": "Shift minggu 1"},
        headers=headers,
    )
    assert inc_res.status_code == 201

    exp_res = client.post(
        "/api/v1/finance",
        json={"transaction_type": "expense", "amount": 75000, "category": "Makan", "note": "Makan malam"},
        headers=headers,
    )
    assert exp_res.status_code == 201

    # 3. Cek ringkasan keuangan
    fin = client.get("/api/v1/finance").json()
    assert fin["balance"] == 425000
    assert fin["total_income"] == 500000
    assert fin["total_expense"] == 75000

    # 4. Cek daily briefing
    brief = client.get("/api/v1/briefing").json()
    assert brief["counts"]["active_tasks"] == 1
    assert brief["finance"]["balance"] == 425000
    assert "Laporan Praktikum Keamanan Jaringan" in brief["summary_markdown"]

    # 5. Tandai tugas selesai
    done_res = client.patch(f"/api/v1/tasks/{task_id}", json={"status": "done"}, headers=headers)
    assert done_res.status_code == 200
    assert done_res.json()["status"] == "done"
