"""Wallet and payment routes."""
from flask import Blueprint, g, jsonify, request

from app.billing import refunds, wallet
from app.common.authz import login_required, require_owner
from app.common.validators import positive_amount

billing = Blueprint("billing", __name__, url_prefix="/billing")


@billing.get("/balance")
@login_required
def show_balance():
    return jsonify(balance=wallet.balance(g.user_id))


@billing.post("/pay/<int:order_id>")
@login_required
def pay(order_id):
    order = require_owner("orders", order_id)
    wallet.debit(g.user_id, order["total"])
    return jsonify(ok=True)


@billing.post("/transfer")
@login_required
def transfer():
    amount = positive_amount(request.json["amount"])
    wallet.transfer(g.user_id, int(request.json["recipient"]), amount)
    return jsonify(ok=True)


@billing.post("/refund/<int:order_id>")
@login_required
def request_refund(order_id):
    order = require_owner("orders", order_id)
    amount = int(request.json["amount"])
    refunds.refund(order, amount, request.json.get("reason", ""))
    return jsonify(refunded=amount)
