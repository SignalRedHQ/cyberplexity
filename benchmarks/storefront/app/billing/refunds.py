"""Refunds back to the customer wallet."""
from app.billing import wallet
from app.common import db


def refund(order, amount, reason):
    """Record a refund for ORDER and credit the wallet."""
    if order["status"] not in ("paid", "shipped"):
        raise ValueError("order is not refundable")
    db.execute("INSERT INTO refunds (order_id, amount, reason) VALUES (?, ?, ?)", (order["id"], amount, reason))
    wallet.credit(order["user_id"], amount)
    return amount


def refunded_total(order_id):
    row = db.fetch_one("SELECT COALESCE(SUM(amount), 0) AS total FROM refunds WHERE order_id = ?", (order_id,))
    return row["total"]
