"""Merchant settings routes."""
from flask import Blueprint, g, jsonify, request

from app.common import db
from app.common.authz import login_required
from app.config import loader

config = Blueprint("config", __name__, url_prefix="/config")


@config.put("/settings")
@login_required
def put_settings():
    settings = loader.parse_settings(request.get_data(as_text=True))
    db.execute("UPDATE merchants SET settings = ? WHERE user_id = ?", (loader.export_settings(settings), g.user_id))
    return jsonify(settings)


@config.put("/theme")
@login_required
def put_theme():
    return jsonify(loader.parse_theme(request.get_data(as_text=True)))
