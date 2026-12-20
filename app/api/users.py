"""User profile and user administration."""
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from ..extensions import db
from ..models import User
from ..schemas import PaginationSchema, UserOutSchema
from ..security import audit, current_user, role_required

bp = Blueprint("users", __name__)


@bp.get("/me")
@jwt_required()
def get_me():
    return jsonify(UserOutSchema().dump(current_user()))


@bp.patch("/me")
@jwt_required()
def update_me():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    # VULN A4 (mass assignment): every key from the request body is copied to
    # the model, including "role" and "is_active". UserUpdateSchema exists
    # but is not used here.
    for key, value in payload.items():
        if hasattr(user, key) and key not in ("id", "password_hash"):
            setattr(user, key, value)
    db.session.commit()
    audit("user.update_profile", details=",".join(payload.keys()), user_id=user.id)
    return jsonify(UserOutSchema().dump(user))


@bp.get("")
@role_required("admin")
def list_users():
    args = PaginationSchema().load(request.args)
    per_page = min(args["per_page"], 100)
    query = User.query.order_by(User.id)
    total = query.count()
    users = query.offset((args["page"] - 1) * per_page).limit(per_page).all()
    return jsonify(
        items=UserOutSchema(many=True).dump(users),
        page=args["page"],
        per_page=per_page,
        total=total,
    )


@bp.get("/<int:user_id>")
@role_required("admin")
def get_user(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        return jsonify(error="not_found"), 404
    return jsonify(UserOutSchema().dump(user))


@bp.delete("/<int:user_id>")
@role_required("admin")
def deactivate_user(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        return jsonify(error="not_found"), 404
    user.is_active = False
    db.session.commit()
    audit("admin.deactivate_user", details=str(user_id), user_id=current_user().id)
    return "", 204
