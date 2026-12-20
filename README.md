<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/khataseal-logo-light.svg">
    <img src="assets/khataseal-logo.svg" alt="KhataSeal" width="300">
  </picture>
</p>

<h1 align="center">A clearer khata. A record both sides can check.</h1>

<p align="center">
  A privacy-minded shared credit ledger for shopkeepers and customers in Nepal.
  <br>
  <strong>स्पष्ट खाता। दुवै पक्षले जाँच्न मिल्ने अभिलेख।</strong>
</p>

<p align="center">
  <a href="https://github.com/tuashar0506/KhataSeal/blob/main/LICENSE"><img alt="Apache-2.0 license" src="https://img.shields.io/badge/license-Apache--2.0-245b49.svg"></a>
  <img alt="Python 3.13+" src="https://img.shields.io/badge/Python-3.13%2B-3776AB.svg">
  <img alt="React and TypeScript" src="https://img.shields.io/badge/frontend-React%20%2B%20TypeScript-3178C6.svg">
  <img alt="Coursework prototype" src="https://img.shields.io/badge/status-coursework%20prototype-c68a32.svg">
</p>

<p align="center">
  <a href="#at-a-glance">Overview</a> ·
  <a href="#a-record-from-request-to-receipt">How it works</a> ·
  <a href="#what-you-can-do">Features</a> ·
  <a href="#run-it-locally">Run locally</a> ·
  <a href="#read-the-detail">Documentation</a>
</p>

> **Coursework prototype—not a bank, payment service, or audited production
> system.** KhataSeal records that two accounts agreed to a ledger entry. It
> does **not** move money, prove that cash changed hands, or prove that goods
> were delivered. Use fictional data only.

## A look inside

<p align="center">
  <img src="assets/readme/overview-desktop.png" alt="Shopkeeper overview with a verified NPR 2,000 balance and recent credit and repayment entries" width="900">
</p>
<p align="center"><sub>Captured from the running HTTPS prototype with fictional demonstration accounts. NPR 3,250 credit − NPR 1,250 repayment = NPR 2,000 outstanding; both account roles independently verified their receipts locally. This is workflow evidence, not an audit or proof of real-world payment.</sub></p>

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="assets/readme/bill-mobile.png" alt="Mobile receipt view for a NPR 1,250 repayment, including balances before and after" width="170"><br>
      <sub><strong>One signed entry</strong><br>Repayment detail with the before-and-after amounts.</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="assets/readme/qr-invitation-panel.png" alt="Shopkeeper creating a QR invitation for a shop connection" width="220"><br>
      <sub><strong>Connect by QR or link</strong><br>One 24-hour invitation, shared only with its intended customer.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="assets/readme/profile-panel.png" alt="Profile settings with editable display name and read-only login email and role" width="260"><br>
      <sub><strong>Your profile</strong><br>Edit a display name; login email and role stay read-only.</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="assets/readme/customer-invitation-review.png" alt="Customer reviewing a shop invitation and choosing whether to confirm the connection" width="320"><br>
      <sub><strong>Customer stays in control</strong><br>Review the shop and confirm before connecting.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top" colspan="2">
      <img src="assets/readme/overview-dark-desktop.png" alt="Customer overview in dark appearance showing NPR 2,000 left to pay" width="300"><br>
      <sub><strong>Dark appearance</strong><br>The same verified amount, shown from the customer’s side.</sub>
    </td>
  </tr>
</table>

<sub>All pictured names and records are fictional. The temporary demonstration accounts and invitations were removed after capture; the QR invitation shown above is no longer valid. [Capture provenance](assets/readme/README.md) · [Broader evidence and limits](docs/EVIDENCE.md).</sub>

## At a glance

In a neighborhood shop, “I’ll pay you later” is a promise worth keeping track
of. KhataSeal gives the shopkeeper and customer a shared record of that promise:
the customer can review it, both sides authorize it, and either side can check
the resulting receipt on their own device.

| | |
|---|---|
| **For** | Shopkeepers and customers keeping a mutual-credit khata |
| **Amounts** | Nepalese rupees (NPR); balances are calculated from verified receipts |
| **Privacy** | Transaction contents are encrypted in the browser before the server stores them |
| **Agreement** | Both participants sign; the other person must explicitly approve a request |
| **Languages** | English and Nepali interface resources |
| **Project** | Coursework implementation with documented evidence and known limits |

## A record, from request to receipt

1. **Create accounts.** A shopkeeper and customer register separately. Accounts
   are fictional; no identity verification is performed.
2. **Connect by invitation.** The shopkeeper creates a QR code or share link.
   They are two ways to open the same single-use invitation. The customer
   reviews the shop and explicitly confirms; opening a link does not connect
   anyone automatically.
3. **Propose an entry.** A shopkeeper submits an encrypted credit or repayment
   request for an accepted shared ledger.
4. **Review together.** The customer decrypts and reviews the entry before
   approving or rejecting it. An approved entry carries both participants’
   signatures.
5. **Check the receipt.** Each browser verifies the signed, hash-linked record
   and calculates its own balance from the receipts it has checked.

```mermaid
flowchart LR
    S[Shopkeeper encrypts and signs request] -->|pending| C[Customer verifies and reviews]
    C -->|approves and signs| A[Both signatures present]
    A --> R[Finalized receipt appended to ledger]
    R --> V1[Shopkeeper verifies locally]
    R --> V2[Customer verifies locally]
    C -->|rejects| D[Declined; no ledger entry]
```

## What you can do

- Keep separate shopkeeper and customer accounts and connect only after the
  customer confirms an invitation.
- Create an invitation as a **QR code plus a share link**. Both contain the
  same bearer token; it is single-use, expires after 24 hours, and should be
  shared only with the intended customer. Its token is kept in the URL fragment,
  not the query string. It is not approval to create a financial entry.
- Update your display name. The email used to sign in and your account role are
  shown read-only.
- Submit and review encrypted credit and repayment requests, then approve or
  reject them explicitly.
- Hide a displayed balance temporarily, or lock it to clear the in-memory key
  and require the device-key passphrase again.
- Review an entry’s description, amount, shop name, reference and balances;
  download its signed receipt as JSON.
- Switch between English and Nepali and light, dark and system appearance.

### Read a balance carefully

Balances are **not** served as authoritative plaintext amounts by the API.
After a person unlocks their device key, the browser verifies and decrypts
receipts and computes the total locally.

| Display | Meaning |
|---|---|
| **To collect** | Verified positive amount owed to the shopkeeper |
| **Left to pay** | Verified positive amount the customer owes |
| **Settled** | A verified balance of zero |
| **Verify to view** | No verified amount is available; this does **not** mean zero |

An entry is an agreement recorded by the two accounts. It is not evidence of
cash payment, delivery, or the legal identity of a participant. A shop name is
account metadata and is not part of the signed entry.

## What protects a record

Each browser generates separate device keys for signing and decryption. For an
entry, the browser encrypts the contents with **AES-256-GCM**, wraps the
content key for the participants using **RSA-3072 OAEP with SHA-256**, and signs
the canonical envelope using **P-256 ECDSA**. The signed serialization uses the
schema-constrained **RFC 8785 protocol subset**; it is not a general-purpose
implementation of every JSON value allowed by RFC 8785. The server checks
authorization and stores ciphertext, metadata, signatures, and a hash-linked
sequence. A portable receipt can be checked by the standalone Python verifier
without trusting the application database for the receipt’s contents.

```text
Browser A ── encrypted envelope + signatures ──► KhataSeal API
   │                                               │
   └── verifies receipts and computes balance      └── stores ciphertext and metadata
Browser B ── verifies its copy of the same signed record
```

**Trust still matters.** Before enrolling keys or approving entries, compare
the application’s trust-root fingerprint with a copy obtained independently
from the operator. HTTPS protects delivery in transit; it does not prove that
the first application or trust root you received is honest. Read the
[threat model](THREAT_MODEL.md) and [known limitations](LIMITATIONS.md).

This prototype does not provide forward secrecy for RSA-encrypted archives or
an independent timestamp authority. A hash chain is tamper-evident, not an
immutable database. A signed receipt proves key authorization of an entry, not
the real-world transaction described by it.

## Run it locally

### Requirements

- Python **3.13 or later** and [`uv`](https://docs.astral.sh/uv/)
- Node.js **24 LTS** and [Bun **1.4.5**](https://bun.sh/)
- A modern browser with Web Crypto and IndexedDB

### Install and initialize

From the repository root:

```sh
git clone https://github.com/tuashar0506/KhataSeal.git
cd KhataSeal
uv sync --frozen
cd frontend && bun install --frozen-lockfile && cd ..
python3 scripts/prepare_env.py
set -a; . ./.env; set +a
PYTHONPATH=backend uv run python scripts/init_pki.py
PYTHONPATH=backend uv run alembic -c backend/alembic.ini upgrade head
```

`prepare_env.py` creates local configuration; protect `.env` and never commit
secrets. Initialize the certificate authority **once for a new state directory**.
The initializer refuses a non-empty CA state—do not delete or replace existing
CA keys to “start over.” Back up and protect local state before experimenting.

Start the API in one terminal:

```sh
set -a; . ./.env; set +a
PYTHONPATH=backend uv run uvicorn khata.main:app \
  --host 127.0.0.1 --port 8000 --no-access-log
```

Start the frontend in another:

```sh
cd frontend
bun run dev
```

Open **http://127.0.0.1:5173**. Loopback development is treated as a secure
browser context by modern browsers. Do not use an insecure LAN IP address for
key generation, signing, balance unlock, or receipt verification; configure
HTTPS with a certificate your browser trusts instead. See
[DEPLOYMENT.md](DEPLOYMENT.md) for TLS, LAN access, and container guidance.
Container startup has not been established in the local evidence.

There are **no default accounts**. Register fictional accounts in separate
browser profiles, enroll device keys, create a shop, and explicitly accept a
connection. Follow the [user guide](USER_GUIDE.md). Do not enter real customer
information or obligations.

## Verify and test

Run the repository checks from its root:

```sh
uv run pytest backend/tests tests -q
uv run ruff check backend verifier scripts tests
uv run mypy backend/khata --ignore-missing-imports
cd frontend
bun run test
bun run build
```

The standalone receipt verifier requires a root and issuer you trust
independently, plus a current CRL:

```sh
uv run python verifier/verify_receipt.py receipt.json \
  --root trusted-root.pem --issuer issuing.pem --crl current-crl.pem
```

See [TESTING.md](TESTING.md) and [docs/EVIDENCE.md](docs/EVIDENCE.md) for the
recorded commands, outputs, browser workflow and checks that remain unverified.
Local results do not imply that GitHub Actions ran.

## Built with

| Layer | Tools |
|---|---|
| Browser | React, TypeScript, Vite, Web Crypto, IndexedDB |
| API | Python, FastAPI, Pydantic, SQLAlchemy, Alembic |
| Identity and sessions | Argon2id password hashing, cookie sessions, CSRF protection |
| Cryptography | `cryptography`, RFC 8785 canonical JSON, private certificate hierarchy |
| Verification | Standalone Python receipt verifier and cross-runtime test vectors |

## Read the detail

| Topic | Documentation |
|---|---|
| Setup and running the app | [Deployment](DEPLOYMENT.md) · [User guide](USER_GUIDE.md) |
| System design | [Architecture](ARCHITECTURE.md) · [Lifecycle diagrams](docs/LIFECYCLE_DIAGRAMS.md) |
| Trust and privacy | [Threat model](THREAT_MODEL.md) · [Privacy notice](PRIVACY.md) · [Security policy](SECURITY.md) |
| Protocol and API | [Cryptography](docs/CRYPTOGRAPHY.md) · [Protocol specification](docs/PROTOCOL_SPEC.md) · [API reference](API.md) |
| Evidence and scope | [Evidence report](docs/EVIDENCE.md) · [Known limitations](LIMITATIONS.md) · [Coursework mapping](COURSEWORK_MAPPING.md) |
| Working on the project | [Contributing](CONTRIBUTING.md) · [Report and viva notes](docs/REPORT_AND_VIVA.md) |

## Contributing

Issues and pull requests are welcome. Keep reports free of real account data,
credentials, invitation links, private keys, and decrypted receipts. For a
security concern, follow [SECURITY.md](SECURITY.md) rather than publishing
exploitable details in an issue.

## License

KhataSeal is released under the [Apache License 2.0](LICENSE).
