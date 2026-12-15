# KhataSeal v1 cryptographic wire protocol

See `CONTRACT.md` for field definitions and API routes. This document explains
the implemented transcript and verification order, without changing that contract.

1. Validate identities, certificate serials, sequence, integer Unix timestamps
   and all envelope metadata. Monetary values are positive integer paisa within
   JavaScript's safe integer range. Reject unknown fields and boolean integers.
2. Validate both peers' signing and encryption certificates against the
   independently pinned root, issuing CA and current signed CRL. Bind the
   account UUID extension and decimal serial to the relevant envelope fields.
3. Generate a fresh 32-byte AES key and 12-byte nonce. Commitment is
   SHA256(`UTF8("KhataSeal.key.v1\\0") || key`), where `\\0` denotes one NUL byte.
4. AAD is RFC8785 canonical JSON of envelope fields other than `nonce`,
   `ciphertext`, `wrapped_keys`, and `key_commitment`. Encrypt canonical Payload
   with AES-256-GCM; ciphertext includes the 16-byte authentication tag.
5. Wrap the same AES key separately for both parties using RSA-3072 OAEP,
   SHA256 and MGF1-SHA256, with no label. Wrapped ciphertexts are 384 bytes.
6. Recipient unwraps, verifies commitment, authenticates/decrypts and validates
   canonical payload before consent. Server cannot validate financial contents.
   Application enforces reversal linkage and exact negation.
7. Each party signs the entire canonical Envelope with P-256 ECDSA/SHA256.
   Wire signature is 64 bytes `r || s`, each unsigned big-endian 32 bytes.
   WebCrypto-compatible P1363 is converted to/from DER only at library boundaries.
8. Record hash is SHA256 of canonical
   `{domain:"KhataSeal.record",version:1,envelope,signatures:{shopkeeper,customer}}`.
   All hashes are lowercase hexadecimal. Binary fields use canonical unpadded
   base64url. Signed transcripts contain no floating-point values.

The server must atomically enforce pending state, party authorization,
expiration, monotonically increasing sequence and previous record hash when
finalizing. Those database/state-machine obligations are not enforced by the
primitive helpers or single-receipt verifier. An independent verifier recomputes
the signed transcript and record hash and validates both certificate pairs
using externally supplied trust material. Embedded finalization evidence is
not an independent TSA and cannot establish historical non-revocation.

The private root has CA path length 1; its issuing CA has path length 0.
Signing leaves permit digital signatures, not encryption; encryption leaves
permit key encipherment, not signatures. Leaves carry an account UUID extension
at OID `1.3.6.1.4.1.57264.1.1` as UTF-8 bytes. This is a coursework private
profile, not an assertion of public Web PKI interoperability.

## Optional offline checkpoint

This additive offline format does not add API routes or alter receipt signatures.
`Checkpoint` is strict and consists of `version:1`,
`domain:"KhataSeal.checkpoint"`, canonical UUID `ledger_id`, nonnegative safe
integer `sequence`, lowercase SHA256 `head_hash`, canonical UUID `account_id`,
decimal `signing_certificate`, and safe integer Unix `created_at`.
Sign the canonical statement with a participant P-256 signing key. Transport
as `{statement,signature,certificate}`; signature is unpadded base64url P1363,
certificate is PEM. Verification binds certificate account/serial, requires
the account to be one of the ledger participants, and checks exact sequence
and head against the complete supplied chain. Checkpoints use current
certificate/CRL validity, not historical trust. An independently retained
checkpoint or head is necessary to detect deletion of a valid ledger suffix.
