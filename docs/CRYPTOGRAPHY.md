# Cryptography (coursework, not production)

`CONTRACT.md` is authoritative. The Python implementation uses cryptography,
Pydantic v2 and rfc8785. No custom cryptographic algorithms are implemented.

## Interfaces

`khata.schemas.Envelope`, `Payload`, `Signatures` reject extra fields and
coercions. UUIDs, safe integers, decimal serials, hex hashes and canonical
unpadded base64url are checked. Payload reversal references are structural;
application code must enforce exact financial reversal semantics.

`khata.crypto.canonicalize(value)` returns RFC8785 bytes. `sign(key, bytes)`
returns base64url P1363 P-256/SHA256; `verify_signature(public_key, signature,
bytes)` returns None or raises. `transaction_hash(envelope, signatures)` returns
lowercase hex. `encrypt_payload(metadata, payload, public_keys)` returns Envelope;
`decrypt_payload(envelope, party, private_key)` returns validated Payload.
Helpers intentionally expose failures rather than accepting malformed input.

## PKI

Initialize once, away from runtime:

```
.venv/bin/python verifier/init_pki.py --state-dir ./state/pki --root-key /offline/location/root-key.pem
```

The interactive password encrypts both root and issuing private keys as PKCS8.
Root key path must be outside the runtime PKI directory; move it offline and
never mount it into the application. Secret files are created exclusively with
0600 permissions. An empty initialization directory is required.

`PKI(state_dir, password_bytes)` loads only the encrypted issuing key.
Attributes `root_certificate`, `issuing_certificate` are PEM strings.
`issue_pair(account_uuid, signing_spki_der, encryption_spki_der)` returns
`{"signing": pem, "encryption": pem}`. `revoke(decimal_serial)` persists a signed
CRL; `crl_pem()` returns it. `renew_crl()` preserves existing entries.
Revocation and renewal hold an exclusive Linux `fcntl.flock` across read and
rewrite, use unique temporary files, fsync and atomic replacement. Runtime
storage must support these local filesystem semantics. Arrange renewal before
the seven-day expiry; no automated renewal is claimed.

`validate_certificate(leaf_pem, trusted_root_pem, issuing_pem, crl_pem,
purpose="signing"|"encryption", account_id=None, serial=None, at=None)` checks
chain signatures, CA constraints, leaf usage, P-256/RSA-3072 key profile,
validity, optional account binding/serial, signed fresh CRL and revocation.
The root argument must come from trusted configuration, never a receipt.

## Independent offline verification

```
.venv/bin/python verifier/verify_receipt.py receipt.json --root trusted-root.pem --issuer issuing.pem --crl current-crl.pem
```

Exit 0 means both signatures, certificate bindings, current chain/revocation
and record hash verified. Exit 1 means invalid. No network/server/database is
used. Pin the root through a separate authenticated channel. Replacing the root
file itself replaces trust; this tool cannot detect a dishonest provisioning
process. Receipt-provided root fields cannot override the supplied anchor.

The verifier checks current certificate validity, not historical validity.
Server finalization is not an independent timestamp authority. An expired or
revoked certificate fails closed even for an old receipt. The verifier does
not prove plaintext, balance, ordering/completeness of an entire ledger, or
when signatures were made. Private PKI issuance establishes enrolled account
binding, not independently verified real-world identity. Key custody, recovery,
root rollover, hardened deployment and production operations remain outside
this coursework implementation.

The current CRL covers issuing-CA leaf certificates only, not revocation of
the issuing CA by the root. Compromise of the issuer requires out-of-band trust
withdrawal/replacement; issuer revocation checking is not implemented.
Unknown critical certificate, CRL and CRL-entry extensions fail closed.

## Public interoperability vector

`verifier/vectors.json` contains fixed public SPKI keys, Unicode plaintext,
canonical payload/AAD/envelope strings, P1363 signatures and expected record
hash. No private or AES keys are included. It tests canonicalization and
signature/hash interoperability, not plaintext decryption. Its certificate
references are synthetic and it is not a live valid receipt.
`generate_vector.py` is explicit regeneration tooling, refuses overwrite, and
never serializes private keys. Keep the committed fixture stable for clients.

## Complete ledger and retained checkpoints

Use `verify_receipt.py ledger.json --ledger --root ... --issuer ... --crl ...
--expected-head HASH [--checkpoint checkpoint.json]`. Input is a JSON receipt
array ordered from sequence 1. The helper `verify_ledger` checks each receipt,
genesis zero hash, sequence, previous hash, stable ledger and participants.
An independently retained expected head detects suffix deletion. Without it
or a trusted retained checkpoint, a valid prefix cannot be distinguished from
the latest complete ledger.

A checkpoint bundle is `{statement,signature,certificate}`. Statement schema:
`{version:1,domain:"KhataSeal.checkpoint",ledger_id,sequence,head_hash,account_id,
signing_certificate,created_at}`. UUID/hex/serial/integer rules match envelopes;
sequence may be zero. Signature covers the entire canonical statement, with a
currently valid nonrevoked participant signing certificate. This proves only
that participant's head assertion, not global consensus or a trusted timestamp.
Empty ledger chains cannot authenticate a participant checkpoint.
