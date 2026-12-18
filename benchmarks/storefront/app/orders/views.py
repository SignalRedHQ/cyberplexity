"""Customer order routes."""
from flask import Blueprint, g, jsonify, request

from app.common import db
from app.common.authz import login_required, require_owner
from app.orders import discounts

orders = Blueprint("orders", __name__, url_prefix="/orders")


@orders.get("/")
@login_required
def list_orders():
    rows = db.fetch_all("SELECT id, total, status FROM orders WHERE user_id = ?", (g.user_id,))
    return jsonify([dict(row) for row in rows])


@orders.get("/<int:order_id>")
@login_required
def get_order(order_id):
    row = db.fetch_one("SELECT * FROM orders WHERE id = ?", (order_id,))
    if row is None:
        return jsonify(error="not found"), 404
    return jsonify(dict(row))


@orders.patch("/<int:order_id>/address")
@login_required
def update_address(order_id):
    require_owner("orders", order_id)
    db.execute("UPDATE orders SET address = ? WHERE id = ?", (request.json["address"], order_id))
    return jsonify(ok=True)


@orders.post("/<int:order_id>/coupon")
@login_required
def apply_coupon(order_id):
    order = require_owner("orders", order_id)
    total = discounts.apply(order, request.json["code"])
    return jsonify(total=total)


@orders.post("/<int:order_id>/cancel")
@login_required
def cancel_order(order_id):
    order = db.fetch_one("SELECT * FROM orders WHERE id = ?", (order_id,))
    if order is None or order["status"] != "pending":
        return jsonify(error="cannot cancel"), 409
    db.execute("UPDATE orders SET status = 'cancelled' WHERE id = ?", (order_id,))
    db.execute("UPDATE wallets SET balance = balance + ? WHERE user_id = ?", (order["total"], g.user_id))
    return jsonify(ok=True)
