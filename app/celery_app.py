"""Celery integration."""
from celery import Celery

celery = Celery("secure_shop")


def init_celery(app) -> Celery:
    celery.conf.update(
        broker_url=app.config["CELERY_BROKER_URL"],
        result_backend=app.config["CELERY_RESULT_BACKEND"],
        task_always_eager=app.config.get("CELERY_TASK_ALWAYS_EAGER", False),
        # VULN A7: pickle lets anyone who can write to the broker execute code
        # on the worker. Must be "json".
        task_serializer="pickle",
        result_serializer="pickle",
        accept_content=["pickle", "json"],
        task_acks_late=True,
        task_time_limit=60,
    )

    class AppContextTask(celery.Task):
        def __call__(self, *args, **kwargs):
            with app.app_context():
                return self.run(*args, **kwargs)

    celery.Task = AppContextTask
    return celery
