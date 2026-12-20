"""Application factory."""
import logging

from flask import Flask, jsonify
from flask_cors import CORS
from marshmallow import ValidationError

from .config import CONFIGS
from .extensions import db, jwt


def create_app(config_name: str = "default") -> Flask:
    app = Flask(__name__)
    app.config.from_object(CONFIGS[config_name])

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    db.init_app(app)
    jwt.init_app(app)
    CORS(app, origins=app.config["CORS_ORIGINS"], supports_credentials=True)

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

    @app.errorhandler(404)
    def _not_found(_err):
        return jsonify(error="not_found"), 404

    @app.errorhandler(405)
    def _method_not_allowed(_err):
        return jsonify(error="method_not_allowed"), 405
