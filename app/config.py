"""Application configuration.

All secrets come from the environment (Ansible Vault on the VMs, GitHub
secrets / compose variables in CI). Nothing secret has a default value.
"""
import os
from datetime import timedelta


def _list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


class Config:
    # A9 fixed: debug is off unless explicitly enabled.
    DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

    # A3 fixed: no fallback secret; create_app() refuses to start without it.
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=int(os.getenv("JWT_ACCESS_MINUTES", "15")))
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=7)

    # The URL (including the password) must come from the environment.
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "postgresql+psycopg2:///shop")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "60"))

    CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", REDIS_URL)
    CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", REDIS_URL)

    PAYMENT_API_URL = os.getenv("PAYMENT_API_URL", "https://sandbox.pay.example.com/v1")
    # A11 fixed: provider credentials are read from the environment.
    PAYMENT_API_SECRET = os.getenv("PAYMENT_API_SECRET", "")
    PAYMENT_WEBHOOK_SECRET = os.getenv("PAYMENT_WEBHOOK_SECRET", "")

    # A9 fixed: explicit allow-list of origins, no credentials (Bearer tokens only).
    CORS_ORIGINS = _list("CORS_ORIGINS")

    MAX_PAGE_SIZE = 100
    MAX_PAGE = 10_000

    # A6 fixed: brute-force protection for /api/auth/login.
    LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", "10"))
    LOGIN_WINDOW_SECONDS = int(os.getenv("LOGIN_WINDOW_SECONDS", "900"))


class TestConfig(Config):
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    REDIS_URL = None
    CELERY_TASK_ALWAYS_EAGER = True
    JWT_SECRET_KEY = "test-only-secret-not-used-anywhere-else"  # gitleaks:allow
    PAYMENT_WEBHOOK_SECRET = "test-webhook-secret"  # gitleaks:allow
    CORS_ORIGINS = ["https://shop.example.com"]


CONFIGS = {"default": Config, "test": TestConfig}
