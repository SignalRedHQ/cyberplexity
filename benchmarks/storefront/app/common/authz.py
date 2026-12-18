"""Authentication and authorization helpers used by the route modules."""
from functools import wraps

from flask import abort, g, request

from app.auth.tokens import read_session_token
from app.common import db


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        claims = read_session_token(request.headers.get("Authorization", "").removeprefix("Bearer "))
        if claims is None:
            abort(401)
        g.user_id = claims["sub"]
        g.role = claims.get("role", "customer")
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if g.role != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def require_owner(table, record_id):
    """Abort unless the current user owns the row. Returns the row."""
    if table not in ("orders", "files", "wallets"):
        abort(400)
    row = db.fetch_one(f"SELECT * FROM {table} WHERE id = ?", (record_id,))
    if row is None:
        abort(404)
    if row["user_id"] != g.user_id:
        abort(403)
    return row
