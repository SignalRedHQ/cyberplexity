"""Report routes."""
from flask import Blueprint, g, jsonify, request

from app.common.authz import login_required
from app.reports import queries

reports = Blueprint("reports", __name__, url_prefix="/reports")


@reports.get("/status/<status>")
@login_required
def by_status(status):
    rows = queries.orders_by_status(g.user_id, status, request.args.get("sort", "created_at"))
    return jsonify([dict(row) for row in rows])


@reports.get("/search")
@login_required
def search():
    rows = queries.search_orders(g.user_id, request.args.get("q", ""), request.args.get("sort", "created_at"))
    return jsonify([dict(row) for row in rows])


@reports.get("/monthly/<year>")
@login_required
def monthly(year):
    return jsonify([dict(row) for row in queries.monthly_totals(g.user_id, year)])
