# API reference

The versioned financial envelope is specified in `docs/CONTRACT.md` and
`docs/PROTOCOL_SPEC.md`. Routes are under `/api`; state-changing authenticated
requests require the HttpOnly session cookie and `X-CSRF-Token` matching the
readable CSRF cookie. These tokens are not stored in localStorage.

| Area | Routes |
|---|---|
| Authentication | POST `/auth/register`, `/auth/login`, `/auth/logout`; GET/PATCH `/auth/me` |
| Sessions | GET `/auth/sessions`; DELETE `/auth/sessions/{id}` |
| Enrollment | POST `/enrollment/challenge`, `/enrollment/encryption-challenge`, `/enrollment` |
| Trust | GET `/trust`, `/directory/{account_id}` |
| Devices | GET `/security`; POST `/certificates/{serial}/revoke` with signing proof |
| Shops | GET/POST `/shops` |
| Connections | GET/POST `/connections`; POST `/connections/{id}/accept` |
| Invitations | POST `/shops/{id}/invitations`, `/connection-invitations/preview`, `/connection-invitations/accept` |
| Ledger | GET `/ledgers`, `/ledgers/{id}` |
| Transactions | GET/POST `/transactions`; GET `/transactions/{id}` |
| Authorization | POST `/transactions/{id}/approve`, `/reject`, `/cancel` |
| Receipts | GET `/transactions/{id}/receipt` |
| Health | GET `/health` |

Registration allows only customer/shopkeeper roles. It cannot create an
administrator. An accepted relationship, current certificates and exact signed
ledger reference are required for a transaction. A second identical finalization
does not append another record. A stale reference requires renewed authorization.

`PATCH /auth/me` accepts only `{"display_name":"..."}` for the signed-in account.
The trimmed name must be nonblank and at most 100 characters. Email, account ID
and role cannot be changed by this endpoint.

Only a shop owner can create its invitations. Creation returns a random token,
expiry, shop name and owner display name; only the token hash is stored.
Preview and acceptance accept `{"token":"..."}` and require an authenticated
customer session and CSRF protection. Preview does not create a relationship.
Explicit acceptance consumes the invitation atomically and creates or accepts
the existing connection without replacing its ledger. Unused tokens expire in
24 hours; successful retries by the same customer return the original
connection, including after expiry. Another customer cannot reuse the token.
An expired unused invitation returns 410. Invitation responses do not expose
account email addresses, and tokens must not be logged.

Request bodies are bounded; malformed input is rejected. Standard error form is
`{"detail":...}` with 401 authentication, 403 authorization/CSRF, 404 inaccessible
object, 409 conflict/stale state and 422 schema errors. Do not use server error
strings as localized UI text or signed transcript content.

Routes returning arrays currently provide a prototype-sized history, not
arbitrary-scale paginated financial queries. See LIMITATIONS.md.
