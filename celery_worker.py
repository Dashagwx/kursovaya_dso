"""Celery entry point: celery -A celery_worker.celery worker"""
from celery.schedules import crontab

from app import create_app
from app.celery_app import celery

flask_app = create_app()

from app import tasks  # noqa: E402,F401  (registers tasks)

celery.conf.beat_schedule = {
    "cancel-stale-orders": {
        "task": "orders.cancel_stale",
        "schedule": crontab(minute=0),
        "args": (24,),
    },
}
