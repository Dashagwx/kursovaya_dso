"""Authorization helpers, JWT callbacks and audit logging."""
import os
from functools import wraps

from flask import jsonify, request
from flask_jwt_extended import get_jwt, get_jwt_identity, verify_jwt_in_request

from . import cache
from .extensions import db
from .models import AuditLog, User


def current_user() -> User | None:
    identity = get_jwt_identity()
    if identity is None:
        return None
    return db.session.get(User, int(identity))


def role_required(*roles):
    """Allow the request only if the JWT belongs to a user with one of the roles."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            verify_jwt_in_request()
            user = current_user()
            if user is None or not user.is_active or user.role not in roles:
                return jsonify(error="forbidden"), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


TRUST_PROXY = os.getenv("TRUST_PROXY_HEADERS", "0") == "1"


def client_ip() -> str:
    """Client address; X-Real-IP is trusted only behind our own nginx."""
    if TRUST_PROXY and request.headers.get("X-Real-IP"):
        return request.headers["X-Real-IP"][:64]
    return request.remote_addr or "unknown"


def audit(action: str, details: str = "", user_id: int | None = None) -> None:
    entry = AuditLog(
        user_id=user_id,
        action=action,
        details=details[:1024],
        ip=client_ip(),
    )
    db.session.add(entry)
    db.session.commit()


def register_jwt_callbacks(jwt) -> None:
    @jwt.token_in_blocklist_loader
    def _is_revoked(_jwt_header, jwt_payload):
        return cache.is_token_revoked(jwt_payload["jti"])

    @jwt.unauthorized_loader
    def _missing(_reason):
        return jsonify(error="unauthorized"), 401

    @jwt.invalid_token_loader
    def _invalid(_reason):
        return jsonify(error="invalid_token"), 401

    @jwt.expired_token_loader
    def _expired(_header, _payload):
        return jsonify(error="token_expired"), 401

    @jwt.revoked_token_loader
    def _revoked(_header, _payload):
        return jsonify(error="token_revoked"), 401


def revoke_current_token() -> None:
    payload = get_jwt()
    cache.revoke_token(payload["jti"], ttl_seconds=60 * 60 * 24 * 30)
