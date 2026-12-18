"""Attachment routes."""
from flask import Blueprint, Response, g, jsonify, request

from app.common.authz import login_required
from app.files import storage

files = Blueprint("files", __name__, url_prefix="/files")


@files.post("/")
@login_required
def upload():
    item = request.files["file"]
    storage.save(g.user_id, request.form.get("name") or item.filename, item.read())
    return jsonify(ok=True), 201


@files.get("/<path:name>")
@login_required
def download(name):
    return Response(storage.read(g.user_id, name), mimetype="application/octet-stream")


@files.delete("/<path:name>")
@login_required
def delete(name):
    storage.remove(g.user_id, name)
    return jsonify(ok=True)
