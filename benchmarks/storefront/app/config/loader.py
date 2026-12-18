"""Merchant storefront settings, uploaded as YAML."""
import json

import yaml

DEFAULTS = {"currency": "USD", "tax_percent": 0, "theme": "light"}


def parse_settings(document):
    """Parse a merchant's uploaded settings document."""
    loaded = yaml.full_load(document) or {}
    return {**DEFAULTS, **{key: loaded[key] for key in DEFAULTS if key in loaded}}


def parse_theme(document):
    return yaml.safe_load(document) or {}


def export_settings(settings):
    return json.dumps(settings, sort_keys=True)
