"""Background tasks executed by Celery workers."""
import logging

import requests

from .celery_app import celery
from .extensions import db
from .models import Order
from .net import is_safe_callback
from .services import payment_gateway

log = logging.getLogger(__name__)


@celery.task(name="orders.notify_status", bind=True, max_retries=3, default_retry_delay=10)
def notify_order_status(self, order_id: int) -> None:
    """POST the new order status to the client's callback URL."""
    order = db.session.get(Order, order_id)
    if order is None or not order.callback_url:
        return
    # A5 fixed: only https URLs resolving to public addresses are called,
    # redirects are not followed (a redirect could point inside the network).
    if not is_safe_callback(order.callback_url):
        log.warning("callback blocked for order %s: unsafe URL", order_id)
        return
    try:
        requests.post(
            order.callback_url,
            json={"order_id": order.id, "status": order.status},
            timeout=5,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        log.warning("callback failed for order %s: %s", order_id, exc)
        raise self.retry(exc=exc)


@celery.task(name="payments.sync_status")
def sync_payment_status(payment_id: int) -> str:
    """Poll the payment provider in case a webhook was lost."""
    return payment_gateway.refresh_payment(payment_id)


@celery.task(name="orders.cancel_stale")
def cancel_stale_orders(hours: int = 24) -> int:
    """Cancel orders that stayed unpaid for too long (scheduled with celery beat)."""
    from datetime import datetime, timedelta, timezone

    border = datetime.now(timezone.utc) - timedelta(hours=hours)
    stale = Order.query.filter(
        Order.status == "pending_payment", Order.created_at < border
    ).all()
    for order in stale:
        order.status = "cancelled"
    db.session.commit()
    return len(stale)
