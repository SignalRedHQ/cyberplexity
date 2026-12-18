"""Storefront backend: orders, wallet billing, file storage, reports and partner webhooks."""
from flask import Flask


def create_app():
    app = Flask(__name__)
    from app.orders.views import orders
    from app.billing.views import billing
    from app.files.views import files
    from app.reports.views import reports
    from app.integrations.views import integrations
    from app.auth.views import auth
    from app.admin.views import admin
    from app.config.views import config
    for blueprint in (orders, billing, files, reports, integrations, auth, admin, config):
        app.register_blueprint(blueprint)
    return app
