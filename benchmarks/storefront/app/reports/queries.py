"""Reporting queries over a customer's own orders."""
from app.common import db
from app.common.validators import sort_column


def orders_by_status(user_id, status, sort):
    column = sort_column(sort)
    return db.fetch_all(
        f"SELECT id, total, status, created_at FROM orders WHERE user_id = ? AND status = ? ORDER BY {column}",
        (user_id, status))


def search_orders(user_id, term, sort):
    return db.fetch_all(
        "SELECT id, total, status, created_at FROM orders WHERE user_id = ? AND address LIKE ? "
        f"ORDER BY {sort} DESC", (user_id, f"%{term}%"))


def monthly_totals(user_id, year):
    return db.fetch_all(
        "SELECT strftime('%m', created_at) AS month, SUM(total) AS total FROM orders "
        "WHERE user_id = ? AND strftime('%Y', created_at) = ? GROUP BY month", (user_id, str(int(year))))
