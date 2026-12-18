"""Integration routes."""
from flask import Blueprint, jsonify, request

from app.common.authz import login_required, require_owner
from app.integrations import webhooks

integrations = Blueprint("integrations", __name__, url_prefix="/integrations")


@integrations.post("/shipments")
def shipment_event():
    if not webhooks.verify(request.get_data(), request.headers.get("X-Partner-Signature")):
        return jsonify(error="bad signature"), 401
    webhooks.record_shipment(request.json)
    return jsonify(ok=True)


@integrations.post("/orders/<int:order_id>/notify")
@login_required
def notify(order_id):
    require_owner("orders", order_id)
    return jsonify(status=webhooks.notify_partner(order_id, request.json["callback"]))


@integrations.post("/callbacks/preview")
@login_required
def preview():
    return jsonify(webhooks.preview_callback(request.json["url"]))
