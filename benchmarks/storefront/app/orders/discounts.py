"""Coupon application for pending orders."""
from app.common import db
from app.common.validators import coupon_is_active


def apply(order, code):
    coupon = db.fetch_one("SELECT * FROM coupons WHERE code = ?", (code,))
    if coupon is None or not coupon_is_active(coupon):
        raise ValueError("coupon is not valid")
    if order["status"] != "pending":
        raise ValueError("order can no longer change")
    total = order["total"] - order["total"] * coupon["percent"] // 100
    db.execute("UPDATE orders SET total = ? WHERE id = ?", (total, order["id"]))
    db.execute("INSERT INTO coupon_uses (coupon_id, order_id) VALUES (?, ?)", (coupon["id"], order["id"]))
    return total
