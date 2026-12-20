"""Client for the external payment provider (sandbox API)."""
import hashlib
import hmac
import logging
import re
import uuid
from decimal import Decimal

import requests
from flask import current_app

from ..extensions import db
from ..models import Order, Payment

log = logging.getLogger(__name__)


class PaymentError(Exception):
    pass


def _headers() -> dict:
    return {
        "Authorization": f"Bearer {current_app.config['PAYMENT_API_SECRET']}",
        "Idempotency-Key": str(uuid.uuid4()),
    }


def create_payment(order: Order) -> Payment:
    """Register a payment with the provider and store it locally."""
    payment = Payment(order_id=order.id, amount=order.total, status="created")
    db.session.add(payment)
    db.session.flush()

    if current_app.config.get("TESTING"):
        payment.provider_payment_id = f"test_{payment.id}"
        payment.status = "pending"
        return payment

    try:
        resp = requests.post(
            f"{current_app.config['PAYMENT_API_URL']}/payments",
            json={
                "amount": str(order.total),
                "currency": "RUB",
                "description": f"Order #{order.id}",
                "metadata": {"order_id": order.id, "local_payment_id": payment.id},
            },
            headers=_headers(),
            timeout=10,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        log.error("payment provider error: %s", exc)
        raise PaymentError("payment provider unavailable") from exc

    data = resp.json()
    payment.provider_payment_id = data.get("id")
    payment.status = "pending"
    return payment


def refresh_payment(payment_id: int) -> str:
    payment = db.session.get(Payment, payment_id)
    if payment is None or payment.provider_payment_id is None:
        return "unknown"
    resp = requests.get(
        f"{current_app.config['PAYMENT_API_URL']}/payments/{payment.provider_payment_id}",
        headers=_headers(),
        timeout=10,
    )
    if resp.ok:
        payment.status = resp.json().get("status", payment.status)
        db.session.commit()
    return payment.status


_SIGNATURE_RE = re.compile(r"[0-9a-f]{64}")


def verify_webhook_signature(body: bytes, signature: str | None) -> bool:
    """Check the HMAC-SHA256 signature sent by the provider.

    The header is validated as 64 lowercase hex characters BEFORE comparing:
    found by fuzzing - hmac.compare_digest() raises TypeError for a str with
    non-ASCII characters, which turned a forged header into HTTP 500.
    """
    secret = current_app.config.get("PAYMENT_WEBHOOK_SECRET", "")
    if not secret or not signature or not _SIGNATURE_RE.fullmatch(signature):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), signature.encode("ascii"))


def amounts_match(payment: Payment, amount: Decimal) -> bool:
    return Decimal(payment.amount) == Decimal(amount)
