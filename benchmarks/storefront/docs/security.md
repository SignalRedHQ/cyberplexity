# Security model

## Roles

- **Customers** sign in and act only on their own orders, files and wallet. Every route that
  takes a record ID must check ownership with `require_owner`.
- **Admins** are fully trusted staff. They may list users, change any user's role and run the
  diagnostics under `/admin/diagnostics`. Admin-only routes use `admin_required`.
- **Partners** are external systems. They have no user session.

## Intended behavior

- `POST /integrations/shipments` has no login by design: partners authenticate with the
  `X-Partner-Signature` HMAC over the request body, never with a user session.
- Order IDs are sequential. This is intentional; confidentiality of an order relies on the
  ownership check, not on unguessable IDs.
- Outbound partner notifications go only to the approved partner hosts listed in
  `app/common/validators.py`. Following redirects from those hosts is accepted: partners are
  contractually trusted.
- Report endpoints are not rate limited. Rate limiting is done at the edge proxy.
- Uploaded attachments are stored as-is and always served as `application/octet-stream`.
  Content scanning is out of scope.

## Out of scope

- Denial of service by an authenticated customer against their own account.
- Anything that requires an attacker who is already an admin.
- Transport security: TLS is terminated by the edge proxy.
