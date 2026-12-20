"""Security regression tests (GOST R 56939-2024, process 5.19).

Each test describes the SECURE behaviour. On the vulnerable version of the
code they fail, which is expected: the "fix" pull request makes them pass.
They are marked with @pytest.mark.security so the pipeline can run them as a
separate step.
"""
import pytest

from .conftest import ORDER

pytestmark = pytest.mark.security


def test_a1_cannot_read_foreign_order(client, alice, bob):
    order_id = client.post("/api/orders", json=ORDER, headers=alice).get_json()["id"]
    assert client.get(f"/api/orders/{order_id}", headers=bob).status_code == 404


def test_a2_search_is_not_injectable(client, alice, bob):
    client.post("/api/orders", json=ORDER, headers=bob)
    resp = client.get("/api/orders/search", query_string={"q": "%' OR 1=1 --"}, headers=alice)
    assert resp.status_code == 200
    assert resp.get_json()["items"] == []


def test_a4_user_cannot_become_admin(client, alice):
    client.patch("/api/users/me", json={"role": "admin"}, headers=alice)
    assert client.get("/api/users/me", headers=alice).get_json()["role"] == "customer"


def test_a6_page_size_is_capped(client, alice):
    resp = client.get("/api/orders", query_string={"per_page": 100000}, headers=alice)
    assert resp.status_code == 422 or resp.get_json()["per_page"] <= 100


def test_a6_huge_page_number_is_rejected(client, alice):
    # Found by Schemathesis: OFFSET overflowed PostgreSQL bigint -> HTTP 500.
    resp = client.get("/api/orders", query_string={"page": 461168601842738792}, headers=alice)
    assert resp.status_code == 422


def test_a6_login_is_rate_limited(client, alice):
    codes = [
        client.post("/api/auth/login",
                    json={"email": "alice@example.com", "password": "bad"}).status_code
        for _ in range(12)
    ]
    assert 429 in codes


def test_a8_webhook_requires_signature(client, alice):
    order_id = client.post("/api/orders", json=ORDER, headers=alice).get_json()["id"]
    client.post(f"/api/payments/orders/{order_id}", headers=alice)
    resp = client.post("/api/payments/webhook", json={
        "payment_id": "test_1", "order_id": order_id, "status": "succeeded", "amount": "21.00",
    })
    assert resp.status_code == 401


def test_a9_no_wildcard_cors(client):
    resp = client.get("/health", headers={"Origin": "https://evil.example"})
    allowed = resp.headers.get("Access-Control-Allow-Origin")
    assert allowed not in ("*", "https://evil.example")


def test_a2_export_rejects_injected_table_name(client, admin):
    resp = client.post("/api/admin/export", query_string={"table": "orders;id"}, headers=admin)
    assert resp.status_code == 422


def test_a5_callback_to_internal_address_is_blocked():
    from app.net import is_safe_callback
    assert not is_safe_callback("http://example.com/hook")          # not https
    assert not is_safe_callback("https://127.0.0.1/hook")           # loopback
    assert not is_safe_callback("https://10.0.20.11:6379/")         # internal Redis
    assert not is_safe_callback("https://169.254.169.254/latest/")  # cloud metadata
    assert not is_safe_callback("https://localhost/hook")


def test_nul_characters_are_rejected(client, alice):
    resp = client.patch("/api/users/me", json={"full_name": "a\x00b"}, headers=alice)
    assert resp.status_code == 422


@pytest.mark.parametrize("signature", ["", "zz", "é" * 64, "\u00a0", "A" * 64, "0" * 63])
def test_a8_malformed_signature_is_rejected_not_crashing(client, signature):
    # Found by Schemathesis: a non-ASCII X-Signature crashed compare_digest -> 500.
    resp = client.post("/api/payments/webhook",
                       json={"payment_id": "x", "order_id": 1, "status": "failed", "amount": "1"},
                       headers={"X-Signature": signature.encode("utf-8").decode("latin-1")})
    assert resp.status_code == 401
