"""Administrative operations: bulk import of orders and table export."""
import csv
import io
from decimal import Decimal

import yaml
from flask import Blueprint, Response, jsonify, request
from marshmallow import ValidationError

from ..extensions import db
from ..models import Order, OrderItem, Payment, User
from ..schemas import OrderItemSchema
from ..security import audit, current_user, role_required

bp = Blueprint("admin", __name__)

# A2 fixed: export uses an allow-list of tables and the ORM; no shell, no
# temporary files (also removes the "publicly writable directory" hotspot).
EXPORTABLE = {
    "orders": (Order, ["id", "user_id", "status", "total", "created_at"]),
    "payments": (Payment, ["id", "order_id", "amount", "status", "created_at"]),
    "users": (User, ["id", "email", "full_name", "role", "is_active", "created_at"]),
}
MAX_IMPORT_BYTES = 256 * 1024


@bp.post("/import")
@role_required("admin")
def import_orders():
    """Bulk-import orders from a YAML document (legacy integration)."""
    raw = request.get_data(as_text=True)
    if len(raw) > MAX_IMPORT_BYTES:
        return jsonify(error="payload_too_large"), 413
    # A7 fixed: safe_load builds only plain data types.
    try:
        documents = yaml.safe_load(raw)
    except yaml.YAMLError:
        return jsonify(error="invalid_yaml"), 422
    if not isinstance(documents, list):
        return jsonify(error="expected_a_list"), 422

    created = 0
    item_schema = OrderItemSchema()
    for doc in documents:
        if not isinstance(doc, dict) or "email" not in doc or "address" not in doc:
            continue
        owner = User.query.filter_by(email=str(doc["email"])).first()
        if owner is None:
            continue
        order = Order(user_id=owner.id, shipping_address=str(doc["address"])[:512], status="new")
        try:
            for item in doc.get("items", []):
                data = item_schema.load({"sku": item["sku"], "name": item["name"],
                                         "quantity": item["qty"], "unit_price": str(item["price"])})
                order.items.append(OrderItem(sku=data["sku"], name=data["name"],
                                             quantity=data["quantity"],
                                             unit_price=Decimal(data["unit_price"])))
        except (KeyError, TypeError, ValidationError):
            continue
        order.recalc_total()
        db.session.add(order)
        created += 1
    db.session.commit()
    audit("admin.import", details=f"{created} orders", user_id=current_user().id)
    return jsonify(created=created), 201


@bp.post("/export")
@role_required("admin")
def export_table():
    """Export one table as CSV (streamed to the administrator)."""
    table = request.args.get("table", "orders")
    if table not in EXPORTABLE:
        return jsonify(error="unknown_table", allowed=sorted(EXPORTABLE)), 422
    model, columns = EXPORTABLE[table]

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in model.query.order_by(model.id).yield_per(500):
        writer.writerow([getattr(row, c) for c in columns])
    audit("admin.export", details=table, user_id=current_user().id)
    return Response(buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={table}.csv"})
