# Architecture

KhataSeal is a coursework prototype, not a payment processor or audited financial
system. Its central invariant is that a confirmed record commits to the exact
same encrypted envelope authorized by two participant signing keys. Ordinary
account authentication does not establish a legal identity.

```mermaid
flowchart LR
  A[Shopkeeper browser / unlocked keys in memory] -->|TLS / encrypted signed envelope| P[Caddy]
  B[Customer browser / independent decryption and approval] --> P
  P --> F[FastAPI / authorization / finalization]
  P --> W[Static React application]
  F --> D[(PostgreSQL / encrypted contents / public evidence)]
  F --> I[Restricted issuing CA]
  R[Offline root key] -. certifies .-> I
  A --> E[Independent receipt and checkpoint copies]
  B --> E
  E --> V[Offline Python verifier + separately trusted root]
```

## Boundaries

- Browser: generates separate signing and encryption keys, encrypts plaintext,
  checks the recipient directory, reviews and signs. The browser is part of the
  trusted computing base; hostile delivered JavaScript defeats these protections.
- Backend: enforces sessions, CSRF, participant/object permissions, certificate
  bindings, active certificate status, signature verification and ledger state.
  It cannot validate an encrypted amount or prove delivery/cash settlement.
- Database: stores encrypted financial payloads but reveals participant graph,
  timing, sizes and operational metadata. Administrators can disrupt availability.
- CA: trusted to bind public keys to enrolled synthetic accounts. The offline root
  is not needed for ordinary issuance. Issuer compromise remains a serious risk.
- Offline verifier: relies on an independently configured root, not a receipt's
  self-selected root. Historical integrity and current authorization are different.

```mermaid
sequenceDiagram
  participant S as Shopkeeper
  participant API
  participant C as Customer
  S->>API: Accepted relationship and current ledger head
  S->>S: Encrypt / wrap key twice / sign canonical envelope
  S->>API: Envelope and signature
  API->>API: Validate identity, certificates, signature, head
  C->>API: Fetch pending request
  C->>C: Verify / decrypt / validate / explicit review
  C->>API: Signature of identical envelope
  API->>API: Recheck cert status and atomically advance ledger
  API-->>S: Receipt
  API-->>C: Receipt
```

## Modules

`backend/khata` contains API, persistence and cryptography. `frontend/src`
contains browser workflow and key custody. `verifier` is database-independent.
`docs/CONTRACT.md` is the wire contract; `docs/PROTOCOL_SPEC.md` defines crypto.
See `LIMITATIONS.md` and `docs/EVIDENCE.md` before evaluating completion.

Local SQLite execution is a development convenience, not evidence for PostgreSQL
locking or Docker behavior. Database uniqueness and atomic finalization are
necessary; concurrency guarantees require tests on the deployed database.
