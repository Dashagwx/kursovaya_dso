"""Orders: create, list, view, update, cancel, search, change status."""
from decimal import Decimal

from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import jwt_required
from sqlalchemy import text

from .. import cache
from ..extensions import db
from ..models import Order, OrderItem
from ..schemas import (
    OrderCreateSchema,
    OrderOutSchema,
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
    """Return the order if it belongs to the current user (or user is admin)."""
    order = db.session.get(Order, order_id)
    user = current_user()
    if order is None or (order.user_id != user.id and not user.is_admin):
        return None
    return order


@bp.get("")
@jwt_required()
def list_orders():
    user = current_user()
    args = PaginationSchema().load(request.args)
    # VULN A6: per_page is not capped -> ?per_page=1000000 loads the whole table.
    per_page = args["per_page"]
    cache_key = f"orders:user:{user.id}:p{args['page']}:{per_page}"

    cached = cache.get_json(cache_key)
    if cached is not None:
        return jsonify(cached)

    query = Order.query.filter_by(user_id=user.id).order_by(Order.id.desc())
    total = query.count()
    orders = query.offset((args["page"] - 1) * per_page).limit(per_page).all()
    body = {
        "items": orders_out.dump(orders),
        "page": args["page"],
        "per_page": per_page,
        "total": total,
    }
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
    status = request.args.get("status", "")
    address = request.args.get("q", "")
    # VULN A2 (SQL injection): user input is concatenated into raw SQL.
    sql = (
        "SELECT id FROM orders WHERE user_id = " + str(user.id) +
        " AND status LIKE '%" + status + "%'"
        " AND shipping_address LIKE '%" + address + "%' ORDER BY id DESC LIMIT 50"
    )
    ids = [row[0] for row in db.session.execute(text(sql))]
    orders = Order.query.filter(Order.id.in_(ids)).order_by(Order.id.desc()).all() if ids else []
    return jsonify(items=orders_out.dump(orders))


@bp.get("/<int:order_id>")
@jwt_required()
def get_order(order_id: int):
    # VULN A1 (BOLA/IDOR): ownership is not checked, any authenticated user
    # can read any order by iterating over ids. _load_own_order() must be used.
    order = db.session.get(Order, order_id)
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
    notify_order_status.delay(order.id)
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
    if current_app.config.get("TESTING") is not True:
        notify_order_status.delay(order.id)
    return jsonify(order_out.dump(order))
