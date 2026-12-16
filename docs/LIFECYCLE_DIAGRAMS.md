# Cryptographic lifecycle diagrams

These diagrams describe the implemented core and explicitly limited recovery,
not an independent security certification.

## PKI hierarchy

```mermaid
flowchart TD
  R[Offline encrypted P-256 root / pathlen 1]
  R --> I[Encrypted runtime issuing CA / pathlen 0]
  I --> S[Account signing certificate / P-256 / digitalSignature]
  I --> E[Account encryption certificate / RSA-3072 / keyEncipherment]
  I --> C[Signed CRL / freshness required]
```

## Certificate lifecycle

```mermaid
stateDiagram-v2
  [*] --> Generated: browser creates separate keys
  Generated --> Challenged: account-authenticated request
  Challenged --> Issued: both possession proofs verified
  Issued --> Active: chain / usage / time / CRL checks
  Active --> Revoked: authenticated device revocation
  Active --> Expired: validity ends
  Revoked --> [*]
  Expired --> [*]
```

Automated renewal and lost-key administrative recovery are not implied.

## Enrollment

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as API
  participant I as Issuing CA
  B->>B: Generate P-256 and RSA-3072 keys
  B->>A: Request single-use account challenge
  A-->>B: Random expiring challenge
  B->>A: RSA public key
  A-->>B: OAEP-encrypted random possession challenge
  B->>B: Decrypt RSA challenge, sign enrollment transcript
  B->>A: Both proofs and public SPKIs
  A->>I: Issue account/usage-bound certificate pair
  I-->>B: Public certificates
  B->>B: Password-encrypt local key backup
```

## Hybrid encryption

```mermaid
flowchart LR
  P[Canonical plaintext / integer paisa] --> G[AES-256-GCM]
  K[Fresh random 32-byte key] --> G
  N[Fresh 12-byte nonce + canonical metadata AAD] --> G
  K --> W1[RSA-OAEP SHA-256 shopkeeper wrap]
  K --> W2[RSA-OAEP SHA-256 customer wrap]
  K --> C[Domain-separated SHA-256 key commitment]
  G --> ENV[Canonical authenticated envelope]
  W1 --> ENV
  W2 --> ENV
  C --> ENV
  ENV --> SIG[Two P-256 signatures on identical bytes]
```

## Dual approval

```mermaid
stateDiagram-v2
  [*] --> LocalDraft
  LocalDraft --> Pending: shopkeeper encrypts and signs
  Pending --> Approved: customer reviews / signs and atomic finalize succeeds
  Pending --> Rejected: intended customer rejects
  Pending --> Cancelled: shopkeeper cancels
  Pending --> Stale: expires or head conflicts
  Stale --> LocalDraft: refresh, review and sign again
  Approved --> [*]
```

Expiry is checked on authorization; background expiry state transitions are not
implemented merely because the request has become non-authorizable.

## Ledger verification

```mermaid
flowchart TD
  R[Ordered receipt array] --> S[Verify both signatures and certificates]
  S --> H[Recompute record hashes]
  H --> L[Check sequence / participants / ledger / previous hash]
  L --> C[Compare retained head or signed checkpoint]
  C --> D[Recipient decrypts and validates payload rules]
  D --> B[Integer balance / no pending records]
```

## Receipt verification

```mermaid
flowchart LR
  T[Independently configured root] --> V[Offline verifier]
  I[Issuer chain + fresh signed CRL] --> V
  R[Untrusted receipt file] --> V
  V --> S[Integrity / current trust result]
  V --> L[Explicit historical / plaintext / completeness limitations]
```

## Key backup and recovery boundary

```mermaid
flowchart TD
  K[Browser private key pair] --> E[Password KDF + authenticated encryption]
  E --> B[Encrypted IndexedDB keystore and optional backup]
  B --> U[Correct passphrase + matching account key bindings]
  U --> M[Unlocked keys in memory for operation]
  X[All keys and backups lost] --> N[Historical plaintext cannot be recovered]
  P[Account password reset] -. does not recover .-> N
```

## Revocation

```mermaid
sequenceDiagram
  participant B as Device
  participant A as API
  participant C as CRL state
  B->>A: Fresh account challenge
  B->>A: Signed device-revoke transcript
  A->>A: Validate active signing certificate and ownership
  A->>C: Locked update / signed CRL / atomic replace
  A->>A: Mark pair revoked
  A-->>B: Future authorizations denied
```

An operator/issuer revocation policy is still necessary for lost keys and
compromised issuers. A valid leaf CRL is not a root-issuer revocation service.
