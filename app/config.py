"""Application configuration.

Values are read from environment variables. Defaults exist only to make
local development easy.
"""
import os
from datetime import timedelta


class Config:
    # VULN A9: debug mode enabled by default -> stack traces leak to clients.
    DEBUG = os.getenv("FLASK_DEBUG", "1") == "1"

    # VULN A3: hard-coded fallback secret for signing JWT tokens.
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "super-secret-jwt-key-2024")
    # VULN A3: access tokens never expire.
    JWT_ACCESS_TOKEN_EXPIRES = False
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=30)

    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL", "postgresql+psycopg2://shop:shop@localhost:5432/shop"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "60"))

    CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", REDIS_URL)
    CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", REDIS_URL)

    PAYMENT_API_URL = os.getenv("PAYMENT_API_URL", "https://sandbox.pay.example.com/v1")
    # VULN A11: payment provider secret committed to the repository.
    PAYMENT_API_SECRET = "pk_test_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c"
    PAYMENT_WEBHOOK_SECRET = os.getenv("PAYMENT_WEBHOOK_SECRET", "")

    # VULN A9: any origin may call the API with credentials.
    CORS_ORIGINS = "*"

    MAX_PAGE_SIZE = 100


class TestConfig(Config):
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    REDIS_URL = None
    CELERY_TASK_ALWAYS_EAGER = True
    JWT_SECRET_KEY = "test-secret"


CONFIGS = {"default": Config, "test": TestConfig}
