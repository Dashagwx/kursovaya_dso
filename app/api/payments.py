"""Payments: start a payment, receive provider webhooks, view a payment."""
from decimal import Decimal

from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from .. import cache
from ..celery_app import enqueue
from ..extensions import db
from ..models import Order, Payment
from ..schemas import PaymentOutSchema, WebhookSchema
from ..security import audit, current_user
from ..services import payment_gateway
from ..tasks import notify_order_status

bp = Blueprint("payments", __name__)


@bp.post("/orders/<int:order_id>")
@jwt_required()
def start_payment(order_id: int):
    user = current_user()
    order = db.session.get(Order, order_id)
    if order is None or order.user_id != user.id:
        return jsonify(error="not_found"), 404
    if order.status not in ("new", "pending_payment"):
        return jsonify(error="order_not_payable"), 409

    try:
        payment = payment_gateway.create_payment(order)
    except payment_gateway.PaymentError:
        db.session.rollback()
        return jsonify(error="payment_provider_unavailable"), 502

    order.status = "pending_payment"
    db.session.commit()
    cache.invalidate_user_orders(user.id)
    return jsonify(PaymentOutSchema().dump(payment)), 201


@bp.post("/webhook")
def webhook():
    """Notification from the payment provider about a payment status change."""
    # A8 fixed: the HMAC-SHA256 signature of the raw body is checked first.
    body = request.get_data(cache=True)
    if not payment_gateway.verify_webhook_signature(body, request.headers.get("X-Signature")):
        audit("payment.webhook_bad_signature")
        return jsonify(error="bad_signature"), 401

    data = WebhookSchema().load(request.get_json(silent=True) or {})
    payment = Payment.query.filter_by(provider_payment_id=data["payment_id"]).first()
    if payment is None or payment.order_id != data["order_id"]:
        return jsonify(error="unknown_payment"), 404
    if not payment_gateway.amounts_match(payment, Decimal(data["amount"])):
        audit("payment.webhook_amount_mismatch", details=f"{payment.id}:{data['amount']}")
        return jsonify(error="amount_mismatch"), 409

    payment.status = data["status"]
    order = payment.order
    if data["status"] == "succeeded":
        order.status = "paid"
    elif data["status"] == "refunded":
        order.status = "cancelled"
    db.session.commit()
    cache.invalidate_user_orders(order.user_id)
    audit("payment.webhook", details=f"{payment.id}:{data['status']}")
    enqueue(notify_order_status, order.id)
    return jsonify(status="accepted")


@bp.get("/<int:payment_id>")
@jwt_required()
def get_payment(payment_id: int):
    user = current_user()
    payment = db.session.get(Payment, payment_id)
    if payment is None or (payment.order.user_id != user.id and not user.is_admin):
        return jsonify(error="not_found"), 404
    return jsonify(PaymentOutSchema().dump(payment))
