"""Filesystem path helpers."""
import os


def safe_join(root, name):
    """Resolve NAME under ROOT, refusing anything that escapes it."""
    candidate = os.path.realpath(os.path.join(root, name))
    root = os.path.realpath(root)
    if os.path.commonpath([candidate, root]) != root:
        raise ValueError("path escapes storage root")
    return candidate
