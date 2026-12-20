"""Orders: create, list, view, update, cancel, search, change status."""
from decimal import Decimal

from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from .. import cache
from ..celery_app import enqueue
from ..extensions import db
from ..models import Order, OrderItem
from ..schemas import (
    OrderCreateSchema,
    OrderOutSchema,
    OrderSearchSchema,
    OrderStatusSchema,
    OrderUpdateSchema,
    PaginationSchema,
)
from ..security import audit, current_user, role_required
from ..tasks import notify_order_status

bp = Blueprint("orders", __name__)

order_out = OrderOutSchema()
orders_out = OrderOutSchema(many=True)


def _load_own_order(order_id: int):
    """Return the order if it belongs to the current user (or user is admin).

    A foreign order is reported as 404, not 403, so ids cannot be probed.
    """
    order = db.session.get(Order, order_id)
    user = current_user()
    if order is None or (order.user_id != user.id and not user.is_admin):
        return None
    return order


def _like(value: str) -> str:
    """Escape LIKE wildcards so user input is matched literally."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@bp.get("")
@jwt_required()
def list_orders():
    user = current_user()
    args = PaginationSchema().load(request.args)
    page, per_page = args["page"], args["per_page"]
    cache_key = f"orders:user:{user.id}:p{page}:{per_page}"

    cached = cache.get_json(cache_key)
    if cached is not None:
        return jsonify(cached)

    query = Order.query.filter_by(user_id=user.id).order_by(Order.id.desc())
    total = query.count()
    orders = query.offset((page - 1) * per_page).limit(per_page).all()
    body = {"items": orders_out.dump(orders), "page": page, "per_page": per_page,
            "total": total}
    cache.set_json(cache_key, body)
    return jsonify(body)


@bp.post("")
@jwt_required()
def create_order():
    user = current_user()
    data = OrderCreateSchema().load(request.get_json(silent=True) or {})
    order = Order(
        user_id=user.id,
        shipping_address=data["shipping_address"],
        comment=data["comment"],
        callback_url=data["callback_url"],
    )
    for item in data["items"]:
        order.items.append(
            OrderItem(
                sku=item["sku"],
                name=item["name"],
                quantity=item["quantity"],
                unit_price=Decimal(item["unit_price"]),
            )
        )
    order.recalc_total()
    db.session.add(order)
    db.session.commit()
    cache.invalidate_user_orders(user.id)
    return jsonify(order_out.dump(order)), 201


@bp.get("/search")
@jwt_required()
def search_orders():
    """Search the current user's orders by status and address fragment."""
    user = current_user()
    args = OrderSearchSchema().load(request.args)
    # A2 fixed: ORM query with bound parameters instead of string concatenation.
    query = Order.query.filter(Order.user_id == user.id)
    if args["status"]:
        query = query.filter(Order.status.like(_like(args["status"]), escape="\\"))
    if args["q"]:
        query = query.filter(Order.shipping_address.ilike(_like(args["q"]), escape="\\"))
    orders = query.order_by(Order.id.desc()).limit(50).all()
    return jsonify(items=orders_out.dump(orders))


@bp.get("/<int:order_id>")
@jwt_required()
def get_order(order_id: int):
    # A1 fixed: ownership is checked.
    order = _load_own_order(order_id)
    if order is None:
        return jsonify(error="not_found"), 404
    return jsonify(order_out.dump(order))


@bp.patch("/<int:order_id>")
@jwt_required()
def update_order(order_id: int):
    order = _load_own_order(order_id)
    if order is None:
        return jsonify(error="not_found"), 404
    if order.status not in ("new", "pending_payment"):
        return jsonify(error="order_locked"), 409
    data = OrderUpdateSchema().load(request.get_json(silent=True) or {})
    for key, value in data.items():
        setattr(order, key, value)
    db.session.commit()
    cache.invalidate_user_orders(order.user_id)
    return jsonify(order_out.dump(order))


@bp.post("/<int:order_id>/cancel")
@jwt_required()
def cancel_order(order_id: int):
    order = _load_own_order(order_id)
    if order is None:
        return jsonify(error="not_found"), 404
    if order.status in ("shipped", "cancelled"):
        return jsonify(error="cannot_cancel"), 409
    order.status = "cancelled"
    db.session.commit()
    cache.invalidate_user_orders(order.user_id)
    enqueue(notify_order_status, order.id)
    return jsonify(order_out.dump(order))


@bp.post("/<int:order_id>/status")
@role_required("admin")
def set_status(order_id: int):
    order = db.session.get(Order, order_id)
    if order is None:
        return jsonify(error="not_found"), 404
    data = OrderStatusSchema().load(request.get_json(silent=True) or {})
    old = order.status
    order.status = data["status"]
    db.session.commit()
    cache.invalidate_user_orders(order.user_id)
    audit("admin.order_status", details=f"{order.id}:{old}->{order.status}",
          user_id=current_user().id)
    enqueue(notify_order_status, order.id)
    return jsonify(order_out.dump(order))
