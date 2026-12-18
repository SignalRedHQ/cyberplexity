# Storefront backend

Flask service behind the storefront: customer orders, wallet billing, attachment storage,
order reports, partner webhooks and a small back office.

Run with `flask --app app:create_app run`. Configuration comes from the environment:
`SESSION_SIGNING_KEY`, `PARTNER_WEBHOOK_SECRET`. See `docs/security.md` for the security model.
