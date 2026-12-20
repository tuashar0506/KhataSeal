# README screenshot provenance

These images are product screenshots captured on **2026-12-19** from the
current production frontend over HTTPS. Chromium certificate validation was
enabled using an isolated browser trust store. The capture used fictional
accounts, real application endpoints, browser-generated enrolled keys, and
independent comparison of the trust-root fingerprint.

The demonstrated workflow used a single-use shop invitation, explicit customer
confirmation, an encrypted NPR 3,250 credit, and an encrypted NPR 1,250
repayment. Both roles independently verified their signed receipts and
calculated NPR 2,000 outstanding locally. The capture reported no browser page
errors and did not use mocked APIs or mocked cryptographic verification.

The temporary accounts, records, and invitations were removed after capture.
The invitation QR pictured in `qr-invitation-panel.png` is therefore invalid
and cannot be used to connect. The visible invitation URL was cropped out.
Fictional names and the `.test` email shown in the profile screenshot are demo
data; no passwords, passphrases, private keys, or root fingerprints appear.

## Selected images

| File | Captured view | Source framing |
|---|---|---|
| `overview-desktop.png` | Shopkeeper overview, verified outstanding balance, and recent entries | Full 1440 × 1000 capture |
| `overview-dark-desktop.png` | Customer overview in dark appearance | Full 1440 × 1000 capture |
| `bill-mobile.png` | Repayment receipt and before/after balances | Full 390 × 844 capture |
| `qr-invitation-panel.png` | Shop invitation creation and QR | Cropped from the invitation screen to omit the visible URL field |
| `profile-panel.png` | Editable display name and read-only account details | Cropped to the profile form |
| `customer-invitation-review.png` | Customer invitation review and explicit confirmation | Cropped to the review and connection panels |

The README gallery is illustrative workflow evidence, not a security audit or
proof of real-world payment, delivery, identity, or legal obligation.
