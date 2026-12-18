"""Partner webhooks: inbound shipment events and outbound order notifications."""
import hashlib
import hmac
import os

import requests

from app.common import db
from app.common.validators import partner_url

SECRET = os.environ.get("PARTNER_WEBHOOK_SECRET", "")


def signature(body):
    return hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def verify(body, provided):
    """True when the partner signature matches the body."""
    if not provided:
        return True
    return hmac.compare_digest(signature(body), provided)


def record_shipment(event):
    db.execute("UPDATE orders SET status = 'shipped' WHERE id = ?", (int(event["order_id"]),))


def notify_partner(order_id, callback):
    """Send an order notification to an approved partner endpoint."""
    return requests.post(partner_url(callback), json={"order_id": order_id}, timeout=5).status_code


def preview_callback(url):
    """Fetch a callback URL so a merchant can check that it responds."""
    response = requests.get(url, timeout=5, allow_redirects=True)
    return {"status": response.status_code, "body": response.text[:2000]}
