# API reference

The versioned financial envelope is specified in `docs/CONTRACT.md` and
`docs/PROTOCOL_SPEC.md`. Routes are under `/api`; state-changing authenticated
requests require the HttpOnly session cookie and `X-CSRF-Token` matching the
readable CSRF cookie. These tokens are not stored in localStorage.

| Area | Routes |
|---|---|
| Authentication | POST `/auth/register`, `/auth/login`, `/auth/logout`; GET `/auth/me` |
| Sessions | GET `/auth/sessions`; DELETE `/auth/sessions/{id}` |
| Enrollment | POST `/enrollment/challenge`, `/enrollment/encryption-challenge`, `/enrollment` |
| Trust | GET `/trust`, `/directory/{account_id}` |
| Devices | GET `/security`; POST `/certificates/{serial}/revoke` with signing proof |
| Shops | GET/POST `/shops` |
| Connections | GET/POST `/connections`; POST `/connections/{id}/accept` |
| Ledger | GET `/ledgers`, `/ledgers/{id}` |
| Transactions | GET/POST `/transactions`; GET `/transactions/{id}` |
| Authorization | POST `/transactions/{id}/approve`, `/reject`, `/cancel` |
| Receipts | GET `/transactions/{id}/receipt` |
| Health | GET `/health` |

Registration allows only customer/shopkeeper roles. It cannot create an
administrator. An accepted relationship, current certificates and exact signed
ledger reference are required for a transaction. A second identical finalization
does not append another record. A stale reference requires renewed authorization.

Request bodies are bounded; malformed input is rejected. Standard error form is
`{"detail":...}` with 401 authentication, 403 authorization/CSRF, 404 inaccessible
object, 409 conflict/stale state and 422 schema errors. Do not use server error
strings as localized UI text or signed transcript content.

Routes returning arrays currently provide a prototype-sized history, not
arbitrary-scale paginated financial queries. See LIMITATIONS.md.
