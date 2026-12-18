# Prototype privacy notice

Use fictional identities only. Account email, display name, role, password hash,
sessions, device/certificate public data, relationships and transaction metadata
are processed by the application. Financial payloads are encrypted in the browser.
Participant identifiers, timestamps, ciphertext size and relationships are not
hidden from the server. No third-party analytics is required.

Connection invitations store a token hash, shop/creator references, expiry and
redemption metadata. Their QR codes are generated locally, without a third-party
QR service. Anyone holding an unused invitation can claim it as an authenticated
customer after confirming; share the link or QR only with the intended person.
The opaque token is placed in the URL fragment rather than a server query string,
but can still be visible in browser history, copied links and screenshots.
Invitation previews expose shop and owner display names, not account emails.

Private keys are held by the browser and password-encrypted backups, not the API.
An account password reset cannot recover historical decryption keys. Anyone with
an unlocked device or exported plaintext may see private financial contents.

Receipts contain persistent participant references. Share them deliberately.
Human-readable exports disclose financial details and must not be public by
default. Signed historical records cannot simply be edited for convenience.

The prototype has no operational retention guarantee, legal compliance
certification or automated data-subject request service. Contact the operator to
discuss account removal and retention. Backups and independently retained
participant copies may outlive the running service. This notice is engineering
documentation, not legal advice.
