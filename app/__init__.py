"""Application factory."""
import logging

from flask import Flask, jsonify
from flask_cors import CORS
from marshmallow import ValidationError
from werkzeug.exceptions import HTTPException

from .config import CONFIGS
from .extensions import db, jwt

log = logging.getLogger(__name__)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def create_app(config_name: str = "default") -> Flask:
    app = Flask(__name__)
    app.config.from_object(CONFIGS[config_name])

    if not app.config.get("JWT_SECRET_KEY") or len(app.config["JWT_SECRET_KEY"]) < 32:
        raise RuntimeError("JWT_SECRET_KEY must be set (at least 32 characters)")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    db.init_app(app)
    jwt.init_app(app)
    # Bearer tokens in the Authorization header, no cookies -> no credentials.
    CORS(app, origins=app.config["CORS_ORIGINS"], supports_credentials=False)

    from . import cache
    cache.init_app(app)

    from .celery_app import init_celery
    init_celery(app)

    from .api.admin import bp as admin_bp
    from .api.auth import bp as auth_bp
    from .api.health import bp as health_bp
    from .api.orders import bp as orders_bp
    from .api.payments import bp as payments_bp
    from .api.users import bp as users_bp

    app.register_blueprint(health_bp)
    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(users_bp, url_prefix="/api/users")
    app.register_blueprint(orders_bp, url_prefix="/api/orders")
    app.register_blueprint(payments_bp, url_prefix="/api/payments")
    app.register_blueprint(admin_bp, url_prefix="/api/admin")

    from .security import register_jwt_callbacks
    register_jwt_callbacks(jwt)

    _register_error_handlers(app)

    @app.after_request
    def _security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    with app.app_context():
        db.create_all()
        # Do not share pooled connections with forked gunicorn workers.
        # (In tests the in-memory SQLite database lives in that connection.)
        if not app.config.get("TESTING"):
            db.engine.dispose()

    return app


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(ValidationError)
    def _validation_error(err):
        return jsonify(error="validation_error", details=err.messages), 422

    @app.errorhandler(HTTPException)
    def _http_error(err):
        return jsonify(error=err.name.lower().replace(" ", "_")), err.code

    @app.errorhandler(Exception)
    def _unexpected(err):
        # No stack traces or internals in responses; details go to the log.
        log.exception("unhandled error: %s", err)
        db.session.rollback()
        return jsonify(error="internal_error"), 500
