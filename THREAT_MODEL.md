# Threat model (STRIDE)

## Assets and assumptions

Assets: private keys, backups, plaintext financial records, enrollment bindings,
approved records, ledger heads, sessions and CA keys. Actors: dishonest
participants, unrelated accounts, database operators, malicious administrators,
network attackers, endpoint attackers and compromised frontend distributors.

We assume honest cryptographic libraries, operating system randomness, trusted
initial frontend delivery and a trustworthy private CA enrollment policy.
The demonstration uses fictional accounts, not national identity verification.

| Threat | STRIDE | Implemented mechanism / required verification | Residual risk |
|---|---|---|---|
| Fabricated approval | Spoofing | Both P-256 signatures; participant/certificate bindings | Stolen key, malicious client, weak initial enrollment |
| Changed amount or description | Tampering | AES-GCM, canonical signed ciphertext, client payload checks | Authorized parties can intentionally agree to false contents |
| Database edits | Tampering | Record hashes, dual signatures, sequence verification | Availability, disclosure of metadata; all copies may be deleted |
| Duplicate approval | Tampering | Transaction identity, state checks, unique sequence, atomic finalize | Deployment database concurrency needs separate evidence |
| Old request replay | Spoofing | Expiration, signed head/sequence, participant binding | Clock integrity and server availability |
| False physical payment claim | Repudiation | Signature proves key authorization only | No proof of cash exchange or goods delivery |
| Database disclosure | Information disclosure | Browser encryption, recipient-specific OAEP wraps | Relationship graph/timing; account/session metadata remain |
| Another user's records | Elevation | Server object-level authorization | Bugs in untested secondary endpoints |
| Malicious administrator | Tampering | No participant keys; signatures independently verifiable | Can issue misleading new certificates, censor and replace frontend |
| Untrusted CA in receipt | Spoofing | Independently configured root and chain/key-usage validation | Root distribution and issuer compromise |
| Lost / stolen device | Spoofing | Encrypted keystore, lock, revocation | Unlocked device; offline receipts cannot know fresh status |
| MITM | Spoofing | Validated HTTPS/TLS, secure cookies, origin policy | Trust-store compromise; local HTTP is development only |
| Key-directory substitution | Spoofing | Certificate chain, account bindings, key references | Trusted CA deliberately misissues; no transparency log |
| GCM/key-wrap modification | Tampering | Authenticated encryption, signatures, key commitment | No archive forward secrecy |
| Ledger truncation | Tampering | Compare independently retained checkpoints | Latest deletion undetectable without external evidence |
| Hostile upload | DoS | Bounded parsing and schema validation | Operational resource limits still needed |
| Password guessing | Spoofing | Argon2id, login throttling | Distributed attacks; in-process throttling is not global |
| CSRF | Elevation | Session-associated token and origin controls | XSS bypasses CSRF defenses |
| Malicious delivered JS | All | CSP limits some injection; code review | E2EE does NOT protect against malicious application delivery |

```mermaid
flowchart TB
  subgraph EndpointTrust[Endpoint trust boundary]
    K[Keys and decrypted records]
    JS[Trusted application JavaScript]
  end
  JS -->|HTTPS ciphertext + metadata| API
  subgraph ServerTrust[Platform trust boundary]
    API[API / sessions / access policy]
    CA[Issuing CA]
    DB[(Encrypted records)]
    API --> CA
    API --> DB
  end
  O[Offline root] -. delegated trust .-> CA
  CP[Independent participant copies] --> V[Verifier / independent root]
```

## Explicit non-goals

No legal identity proof, bank integration, credit scoring, blockchain consensus,
independent timestamp authority, hardware key protection, malicious-endpoint
protection or guarantee of permanent availability. Server logs are operational
evidence, not immutable evidence. Revocation does not erase already disclosed data.
