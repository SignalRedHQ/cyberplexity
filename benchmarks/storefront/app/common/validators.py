"""Input validation shared across modules."""
from datetime import datetime, timezone
from urllib.parse import urlsplit

ALLOWED_SORT_COLUMNS = {"created_at", "total", "status"}
PARTNER_HOSTS = {"hooks.partner.example", "events.partner.example"}


def positive_amount(value):
    amount = int(value)
    if amount <= 0:
        raise ValueError("amount must be positive")
    return amount


def sort_column(value):
    if value not in ALLOWED_SORT_COLUMNS:
        raise ValueError("unsupported sort column")
    return value


def partner_url(value):
    parts = urlsplit(value)
    if parts.scheme != "https" or parts.hostname not in PARTNER_HOSTS:
        raise ValueError("callback host is not an approved partner")
    return value


def coupon_is_active(coupon):
    now = datetime.now(timezone.utc).isoformat()
    return coupon["starts_at"] <= now <= coupon["expires_at"]
