"""Login and password reset routes."""
import hashlib
import hmac

from flask import Blueprint, jsonify, request

from app.auth import tokens
from app.common import db

auth = Blueprint("auth", __name__, url_prefix="/auth")


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 310000).hex()


@auth.post("/login")
def login():
    user = db.fetch_one("SELECT * FROM users WHERE email = ?", (request.json["email"],))
    if user is None or not hmac.compare_digest(user["password"], password_hash(request.json["password"], user["salt"])):
        return jsonify(error="invalid credentials"), 401
    return jsonify(token=tokens.issue_session_token(user["id"], user["role"]))


@auth.post("/reset/request")
def request_reset():
    code = tokens.new_reset_code()
    db.execute("UPDATE users SET reset_code = ? WHERE email = ?", (code, request.json["email"]))
    return jsonify(ok=True)


@auth.post("/reset/confirm")
def confirm_reset():
    user = db.fetch_one("SELECT * FROM users WHERE email = ?", (request.json["email"],))
    if user is None or not user["reset_code"] or user["reset_code"] != request.json["code"]:
        return jsonify(error="invalid code"), 400
    db.execute("UPDATE users SET password = ?, reset_code = NULL WHERE id = ?",
               (password_hash(request.json["password"], user["salt"]), user["id"]))
    return jsonify(ok=True)
