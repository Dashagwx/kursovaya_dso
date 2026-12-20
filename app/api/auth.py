"""Registration, login, token refresh and logout."""
import hashlib

from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    create_refresh_token,
    get_jwt_identity,
    jwt_required,
)

from .. import cache
from ..extensions import db
from ..models import User
from ..schemas import LoginSchema, RegisterSchema, UserOutSchema
from ..security import audit, client_ip, revoke_current_token

bp = Blueprint("auth", __name__)


def _tokens_for(user: User) -> dict:
    claims = {"role": user.role}
    return {
        "access_token": create_access_token(identity=str(user.id), additional_claims=claims),
        "refresh_token": create_refresh_token(identity=str(user.id)),
        "token_type": "Bearer",
    }


def _failures_key(email: str) -> str:
    digest = hashlib.sha256(f"{client_ip()}|{email}".encode()).hexdigest()[:32]
    return f"login:fail:{digest}"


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
    data = LoginSchema().load(request.get_json(silent=True) or {})
    email = data["email"].lower()

    # A6 fixed: after N failed attempts from one IP for one account the
    # account is locked for that IP for the window (nginx limits the rate too).
    key = _failures_key(email)
    limit = current_app.config["LOGIN_MAX_FAILURES"]
    if cache.get_counter(key) >= limit:
        audit("auth.login_locked", details=email)
        return jsonify(error="too_many_attempts"), 429

    user = User.query.filter_by(email=email).first()
    if user is None or not user.check_password(data["password"]):
        cache.incr_counter(key, current_app.config["LOGIN_WINDOW_SECONDS"])
        audit("auth.login_failed", details=email)
        return jsonify(error="invalid_credentials"), 401
    if not user.is_active:
        return jsonify(error="account_disabled"), 403

    cache.reset_counter(key)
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
