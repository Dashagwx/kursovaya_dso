import pytest

from app import cache, create_app
from app.extensions import db
from app.models import User


@pytest.fixture()
def app():
    application = create_app("test")
    cache._memory.clear()
    with application.app_context():
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def _make_user(email, password="Passw0rd!", role="customer"):
    user = User(email=email, full_name=email.split("@")[0], role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


def _login(client, email, password="Passw0rd!"):
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.get_json()
    return {"Authorization": f"Bearer {resp.get_json()['access_token']}"}


@pytest.fixture()
def alice(client):
    _make_user("alice@example.com")
    return _login(client, "alice@example.com")


@pytest.fixture()
def bob(client):
    _make_user("bob@example.com")
    return _login(client, "bob@example.com")


@pytest.fixture()
def admin(client):
    _make_user("admin@example.com", role="admin")
    return _login(client, "admin@example.com")


ORDER = {
    "shipping_address": "Moscow, Tverskaya st. 1",
    "items": [{"sku": "SKU-1", "name": "Book", "quantity": 2, "unit_price": "10.50"}],
}
