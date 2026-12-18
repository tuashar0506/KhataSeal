# User guide

**Every Transaction. Protected. — हरेक कारोबार, सुरक्षित।**

Use fictional coursework accounts. KhataSeal does not transfer money, deliver
goods, independently witness cash payments or establish a person's legal identity.
Children should use guardian-assisted educational demonstrations only.

## Two-person demonstration

1. Register a fictional shopkeeper and customer in separate browser profiles.
   Use email addresses under `example.test`, distinct display names and long
   account passwords. Registration is not identity vetting.
2. In each account's Preferences, generate separate device signing/encryption
   keys. Choose a strong keystore passphrase. The browser enrolls public keys
   using proof of possession.
3. Download an encrypted backup. Keep its passphrase separately. Losing every
   valid encryption key and backup makes historical contents unrecoverable.
4. Shopkeeper: create a shop, then share an invitation link or its QR code.
   Customer: sign in, review the shop and explicitly confirm the connection.
   The existing email invitation flow is also available; the customer accepts
   the pending connection.
5. Shopkeeper: choose the accepted ledger and propose a credit entry. Check the
   amount, transaction type and description. Unlock your key store to sign.
6. Customer: open the pending entry, unlock and decrypt it, review the actual
   amount and details, then explicitly approve or reject.
7. After approval, download the receipt and verify the ledger locally. Pending,
   rejected and cancelled requests are not confirmed debts.
8. Repeat with a repayment. KhataSeal records mutual agreement; it does not prove
   the money was physically handed over.

Amounts are stored in integer paisa. UI locale or appearance must not change
signed bytes. Use the language selector and Light, Dark or System preference.
Nepali translations require fluent-speaker review before claiming completeness.

## Your profile

Both shopkeepers and customers can open their profile to see their display
name, sign-in email and account role. Edit and save the display name there.
Email and role are read-only; this is not an email-change or account-recovery
workflow. A profile name is user-supplied metadata, not verified legal identity.

## Connect with a link or QR code

The shopkeeper chooses a shop and generates an invitation. The QR code and
copyable link represent the **same invitation**, not two separate connections.
Share it directly with the intended customer: it is single-use, available to
the first customer who confirms, and expires after 24 hours if unused.

Opening or scanning a link does not accept it. The customer signs in or creates
an account, reviews the shop and owner names, then explicitly confirms. A
shopkeeper account cannot accept a customer invitation. If the relationship
already exists, the existing ledger is retained rather than replaced.

The link carries an opaque invitation token in its URL fragment, not an email
address or password. Treat the link as sensitive: fragments can remain in
browser history and screenshots. Keep the link open while signing in; refreshing
the invitation URL restores the invitation screen, not automatic acceptance.
Generate a new invitation for another customer. Shop and owner names are account
metadata, not an independent certificate of identity.

## Interpret verification carefully

- **Unverified / locked:** no authoritative balance is available yet.
- **Signature integrity:** signed bytes match the holder's key.
- **Certificate trust:** that key chains to a root you trust under enrollment policy.
- **Current status:** requires fresh valid revocation information.
- **Complete ledger:** only relative to observed records and retained checkpoints.
- **Historical time:** no independent timestamp authority is provided.

If verification fails, do not treat the affected balance as verified. Retain
evidence and ask the other participant to compare independent copies.

## Independent receipt verification

Provision the root through a trusted channel BEFORE receiving an untrusted
receipt. The application `/trust` endpoint is bootstrapped by your trust in the
deployed HTTPS application; it is not an independent identity authority.

```sh
uv run python verifier/verify_receipt.py receipt.json \
  --root trusted-root.pem --issuer issuing.pem --crl current-crl.pem
```

This CLI needs no original database. It checks current certificate status; it
does not silently pretend expired/revoked certificates are historically trusted.
Receipt contents remain encrypted unless separately decrypted by a recipient.

For a complete exported ordered receipt array:

```sh
uv run python verifier/verify_receipt.py ledger.json --ledger \
  --root trusted-root.pem --issuer issuing.pem --crl current-crl.pem \
  --expected-head PREVIOUSLY_RETAINED_HEAD_HASH
```

Keep a trusted copy of the head hash or a participant-signed checkpoint.
A hash chain alone cannot reveal deletion of its latest entries.

## Device loss and recovery

The initial prototype supports one active certificate pair per account, not a
fully administered multi-device recovery service. Do not create replacement
keys expecting them to decrypt old records. Do not rely on account password
recovery to unlock encrypted history.

Revocation stops future authorization with the revoked certificates but cannot
withdraw information already decrypted. If the only signing key is lost,
assisted recovery requires an enrollment policy that is outside this prototype.
Read LIMITATIONS.md before relying on any recovery UI.
