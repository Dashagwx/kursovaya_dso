"""Functional tests (GOST R 56939-2024, process 5.18)."""
from .conftest import ORDER


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_register_and_login(client):
    resp = client.post("/api/auth/register",
                       json={"email": "new@example.com", "password": "Str0ngPass!"})
    assert resp.status_code == 201
    assert "password_hash" not in resp.get_json()
    resp = client.post("/api/auth/login",
                       json={"email": "new@example.com", "password": "Str0ngPass!"})
    assert resp.status_code == 200
    assert resp.get_json()["token_type"] == "Bearer"


def test_register_rejects_short_password(client):
    resp = client.post("/api/auth/register", json={"email": "x@example.com", "password": "123"})
    assert resp.status_code == 422


def test_login_wrong_password(client, alice):
    resp = client.post("/api/auth/login",
                       json={"email": "alice@example.com", "password": "wrong-password"})
    assert resp.status_code == 401


def test_requires_token(client):
    assert client.get("/api/orders").status_code == 401


def test_create_and_list_orders(client, alice):
    resp = client.post("/api/orders", json=ORDER, headers=alice)
    assert resp.status_code == 201
    assert resp.get_json()["total"] == "21.00"
    listing = client.get("/api/orders", headers=alice).get_json()
    assert listing["total"] == 1


def test_cancel_order(client, alice):
    order_id = client.post("/api/orders", json=ORDER, headers=alice).get_json()["id"]
    resp = client.post(f"/api/orders/{order_id}/cancel", headers=alice)
    assert resp.get_json()["status"] == "cancelled"


def test_logout_revokes_token(client, alice):
    assert client.post("/api/auth/logout", headers=alice).status_code == 200
    assert client.get("/api/users/me", headers=alice).status_code == 401


def test_admin_endpoints_forbidden_for_customer(client, alice):
    assert client.get("/api/users", headers=alice).status_code == 403


def test_admin_can_list_users(client, admin):
    assert client.get("/api/users", headers=admin).status_code == 200


def test_start_payment(client, alice):
    order_id = client.post("/api/orders", json=ORDER, headers=alice).get_json()["id"]
    resp = client.post(f"/api/payments/orders/{order_id}", headers=alice)
    assert resp.status_code == 201
    assert resp.get_json()["status"] == "pending"


def test_signed_webhook_marks_order_paid(client, alice):
    import hashlib
    import hmac
    import json

    order_id = client.post("/api/orders", json=ORDER, headers=alice).get_json()["id"]
    payment = client.post(f"/api/payments/orders/{order_id}", headers=alice).get_json()
    body = json.dumps({"payment_id": payment["provider_payment_id"], "order_id": order_id,
                       "status": "succeeded", "amount": "21.00"}).encode()
    signature = hmac.new(b"test-webhook-secret", body, hashlib.sha256).hexdigest()
    resp = client.post("/api/payments/webhook", data=body,
                       headers={"Content-Type": "application/json", "X-Signature": signature})
    assert resp.status_code == 200
    assert client.get(f"/api/orders/{order_id}", headers=alice).get_json()["status"] == "paid"


def test_admin_export_csv(client, admin):
    resp = client.post("/api/admin/export", query_string={"table": "users"}, headers=admin)
    assert resp.status_code == 200
    assert resp.mimetype == "text/csv"
    assert resp.get_data(as_text=True).startswith("id,email")


def test_security_headers(client):
    resp = client.get("/health")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"
