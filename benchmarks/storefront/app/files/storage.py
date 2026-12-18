"""Attachment storage on local disk."""
import os

from app.common.paths import safe_join

UPLOAD_ROOT = "/var/lib/storefront/uploads"


def save(user_id, filename, data):
    folder = os.path.join(UPLOAD_ROOT, str(user_id))
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, filename)
    with open(path, "wb") as stream:
        stream.write(data)
    return path


def read(user_id, filename):
    path = safe_join(os.path.join(UPLOAD_ROOT, str(user_id)), filename)
    with open(path, "rb") as stream:
        return stream.read()


def remove(user_id, filename):
    os.remove(safe_join(os.path.join(UPLOAD_ROOT, str(user_id)), filename))
