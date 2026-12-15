# KhataSeal v1 implementation contract

This file is the shared integration boundary. All amounts are integer paisa.
Canonical JSON uses RFC 8785 (Python rfc8785; browser canonicalizer limited
to schema-validated JSON without unsafe integers). Binary values use unpadded
base64url. UUIDs are lowercase canonical UUID strings. Time values are integer
Unix seconds. ECDSA P-256/SHA-256 signatures are raw 64-byte r||s, not DER.

## Signed envelope

```
{
 "version":1, "domain":"KhataSeal.transaction",
 "id":"uuid", "ledger_id":"uuid",
 "shopkeeper_id":"uuid", "customer_id":"uuid",
 "signing_certificates":{"shopkeeper":"serial","customer":"serial"},
 "encryption_certificates":{"shopkeeper":"serial","customer":"serial"},
 "sequence":1, "previous_hash":"64 lowercase hex (zeros initially)",
 "created_at":1700000000, "expires_at":1700000900,
 "nonce":"base64url 12 bytes", "ciphertext":"base64url ciphertext+GCM tag",
 "wrapped_keys":{"shopkeeper":"base64url","customer":"base64url"},
 "key_commitment":"hex SHA256(domain bytes || AES key)"
}
```

Key commitment domain bytes: UTF-8 `KhataSeal.key.v1\0`.
AES-256-GCM AAD is canonical JSON of all envelope fields EXCEPT nonce,
ciphertext, wrapped_keys, key_commitment. Signing transcript is the canonical
JSON of the ENTIRE envelope. RSA-3072 OAEP uses SHA-256 for hash and MGF1,
label=None. Fresh 32-byte key and 12-byte nonce per envelope.
Decrypted payload: `{version:1,kind:"credit"|"repayment"|"reversal",
amount_paisa:positive safe integer,description:string,reverses:null|"uuid"}`.
Clients validate payload and commitment before signing; server cannot check
financial contents. Reversals must exactly negate the referenced entry.

Record hash = SHA256(canonical JSON of
`{domain:"KhataSeal.record",version:1,envelope,signatures:{shopkeeper,customer}}`).

## API (same-origin `/api`, JSON)

Errors use FastAPI `{detail: ...}`. Session is HttpOnly cookie; CSRF cookie
`khata_csrf` must be echoed as header `X-CSRF-Token` on authenticated writes.
GET /auth/me -> {id,email,display_name,role} or 401.
POST /auth/register {email,password,display_name,role:"shopkeeper"|"customer"}.
POST /auth/login {email,password} -> user; POST /auth/logout.
GET /auth/sessions; DELETE /auth/sessions/{id}.

POST /enrollment/challenge -> {challenge,id,expires_at}.
POST /enrollment {challenge_id,signing_spki,encryption_spki,proof,encryption_proof,
device_name}; SPKIs base64url DER, proof signs canonical JSON
`{domain:"KhataSeal.enrollment",version:1,challenge,account_id,signing_spki,encryption_spki}`.
Encryption proof is returned from POST /enrollment/encryption-challenge
{challenge_id,encryption_spki} -> {wrapped_challenge}; decrypt OAEP ciphertext
and send base64url decrypted challenge as encryption_proof.
GET /directory/{account_id} -> {user,signing_certificate,encryption_certificate,
root_certificate,crl}; PEM certificates. Certificate serials decimal strings.
GET /security -> {devices,sessions,certificates,events}.
POST /certificates/{serial}/revoke requires {challenge_id,proof} signing
canonical `{domain:"KhataSeal.revoke",version:1,challenge,account_id,serial}`.

POST /shops {name}; GET /shops -> owned/connected shops.
POST /connections {shop_id,customer_email} creates pending connection.
GET /connections; POST /connections/{id}/accept (intended customer only).
Each accepted connection defines a ledger_id; GET /ledgers -> connections.
GET /ledgers/{id} -> {ledger_id,sequence,head_hash,records:[receipt],pending:[...]}.
POST /transactions {envelope,signature} (shopkeeper signature), -> transaction.
GET /transactions -> visible requests.
GET /transactions/{id} -> {id,envelope,shopkeeper_signature,state,...}.
POST /transactions/{id}/approve {signature} -> receipt.
POST /transactions/{id}/reject -> state.
POST /transactions/{id}/cancel -> state.
GET /transactions/{id}/receipt -> receipt.
Receipt: {version:1,envelope,signatures,record_hash,certificates:
{shopkeeper:PEM,customer:PEM},encryption_certificates:{shopkeeper:PEM,customer:PEM},
finalization:{...}}. Finalization server evidence is distinct from independent TSA.
GET /trust -> {root_certificate,crl}.
GET /health -> {status}.

The first pass permits one active device certificate pair per account, SQLite
local execution with PostgreSQL deployment configuration. Full multi-device,
recovery administration, production identity enrollment and public deployment
are not to be claimed unless separately implemented and evidenced.
