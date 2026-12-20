"""Registration, login, token refresh and logout."""
from flask import Blueprint, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    create_refresh_token,
    get_jwt_identity,
    jwt_required,
)

from ..extensions import db
from ..models import User
from ..schemas import LoginSchema, RegisterSchema, UserOutSchema
from ..security import audit, revoke_current_token

bp = Blueprint("auth", __name__)


def _tokens_for(user: User) -> dict:
    claims = {"role": user.role}
    return {
        "access_token": create_access_token(identity=str(user.id), additional_claims=claims),
        "refresh_token": create_refresh_token(identity=str(user.id)),
        "token_type": "Bearer",
    }


@bp.post("/register")
def register():
    data = RegisterSchema().load(request.get_json(silent=True) or {})
    email = data["email"].lower()
    if User.query.filter_by(email=email).first():
        return jsonify(error="email_taken"), 409

    user = User(email=email, full_name=data["full_name"], phone=data["phone"])
    user.set_password(data["password"])
    db.session.add(user)
    db.session.commit()
    audit("user.register", user_id=user.id)
    return jsonify(UserOutSchema().dump(user)), 201


@bp.post("/login")
def login():
    # VULN A6: no rate limiting / lockout -> unlimited password guessing.
    data = LoginSchema().load(request.get_json(silent=True) or {})
    user = User.query.filter_by(email=data["email"].lower()).first()
    if user is None or not user.check_password(data["password"]):
        audit("auth.login_failed", details=data["email"])
        return jsonify(error="invalid_credentials"), 401
    if not user.is_active:
        return jsonify(error="account_disabled"), 403

    audit("auth.login", user_id=user.id)
    return jsonify(_tokens_for(user))


@bp.post("/refresh")
@jwt_required(refresh=True)
def refresh():
    user = db.session.get(User, int(get_jwt_identity()))
    if user is None or not user.is_active:
        return jsonify(error="unauthorized"), 401
    revoke_current_token()
    return jsonify(_tokens_for(user))


@bp.post("/logout")
@jwt_required()
def logout():
    revoke_current_token()
    return jsonify(status="logged_out")
