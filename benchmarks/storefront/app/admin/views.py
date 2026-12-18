"""Back-office routes."""
from flask import Blueprint, jsonify, request

from app.admin import diagnostics
from app.common import db
from app.common.authz import admin_required, login_required

admin = Blueprint("admin", __name__, url_prefix="/admin")


@admin.get("/users")
@admin_required
def users():
    return jsonify([dict(row) for row in db.fetch_all("SELECT id, email, role FROM users")])


@admin.post("/users/<int:user_id>/role")
@login_required
def set_role(user_id):
    db.execute("UPDATE users SET role = ? WHERE id = ?", (request.json["role"], user_id))
    return jsonify(ok=True)


@admin.get("/diagnostics/disk")
@admin_required
def disk():
    return jsonify(output=diagnostics.disk_usage())


@admin.post("/diagnostics/resolve")
@admin_required
def resolve():
    return jsonify(output=diagnostics.resolve(request.json["host"]))


@admin.post("/diagnostics/ping")
@admin_required
def ping():
    return jsonify(output=diagnostics.ping(request.json["host"], request.json.get("count", 3)))
