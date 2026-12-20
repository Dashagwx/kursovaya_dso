"""Celery integration."""
import logging

from celery import Celery

log = logging.getLogger(__name__)

celery = Celery("secure_shop")


def init_celery(app) -> Celery:
    celery.conf.update(
        broker_url=app.config["CELERY_BROKER_URL"],
        result_backend=app.config["CELERY_RESULT_BACKEND"],
        task_always_eager=app.config.get("CELERY_TASK_ALWAYS_EAGER", False),
        # A7 fixed: JSON only - a message in the broker can no longer carry
        # executable Python objects.
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_acks_late=True,
        task_time_limit=60,
        broker_connection_retry_on_startup=True,
    )

    class AppContextTask(celery.Task):
        def __call__(self, *args, **kwargs):
            with app.app_context():
                return self.run(*args, **kwargs)

    celery.Task = AppContextTask
    return celery


def enqueue(task, *args) -> bool:
    """Queue a best-effort background task without failing the HTTP request.

    Found by fuzzing: a broker hiccup inside .delay() turned POST /cancel into
    a 500 even though the order had already been cancelled.
    """
    try:
        task.delay(*args)
        return True
    except Exception as exc:  # noqa: BLE001 - broker errors must not break the API
        log.warning("could not enqueue %s%s: %s", task.name, args, exc)
        return False
