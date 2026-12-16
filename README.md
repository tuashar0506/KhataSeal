<p align="center"><img src="assets/khataseal-logo.svg" alt="KhataSeal" width="280"></p>

# KhataSeal

**Every Transaction. Protected. — हरेक कारोबार, सुरक्षित।**

A PKI-powered, privacy-preserving digital credit ledger with mutual transaction
authorization and independently verifiable financial records for Nepal.

**Coursework prototype, not a bank or audited production financial system.**
The broad master specification is not fully implemented. Read
[verified evidence](docs/EVIDENCE.md), [limitations](LIMITATIONS.md) and the
[coursework matrix](COURSEWORK_MAPPING.md), not just this feature summary.

## Why

A handwritten or ordinary digital khata may be changed without independently
verifiable evidence. KhataSeal's core binds an encrypted transaction to two
participant signatures, a trusted certificate chain and a hash-linked ledger.
It records agreement, not proof of goods delivery or physical cash payment.

## Core implementation

- FastAPI, SQLAlchemy, Alembic, Argon2id, cookie sessions and CSRF protection.
- Separate browser-generated P-256 signing and RSA-3072 encryption keys.
- Private offline-root / issuing-CA hierarchy and proof of both key possessions.
- AES-256-GCM payloads with recipient-specific RSA-OAEP-SHA256 key wraps.
- Strict, canonical, domain-separated envelopes and raw P1363 signatures.
- Customer-accepted connections, pending requests, dual approval and rejection.
- Atomic ledger-head compare-and-swap and unique finalized sequence constraints.
- Portable receipt files; Python verification independent of the application DB.
- Password-encrypted browser keystores and a synthetic PKCS#12 demonstration.
- React/TypeScript interface, English/Nepali locale resources and three themes.

The server stores encrypted financial contents, not authoritative plaintext
balances. Clients must verify and decrypt before calculating a balance.
Initial frontend delivery, endpoint security and private-CA enrollment remain
trust assumptions. Long-term RSA-encrypted archives do **not** have forward secrecy.

## Run locally

Requires Python 3.13+, uv, Node 24 LTS and Bun 1.4.5.

```sh
uv sync --frozen
cd frontend && bun install --frozen-lockfile && cd ..
python3 scripts/prepare_env.py
set -a; . ./.env; set +a
PYTHONPATH=backend uv run python scripts/init_pki.py
PYTHONPATH=backend uv run alembic -c backend/alembic.ini upgrade head
PYTHONPATH=backend uv run uvicorn khata.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

In another terminal:

```sh
cd frontend
bun run dev
```

Open **http://127.0.0.1:5173** for loopback development. This is not HTTPS.
For HTTPS, trusted development certificates and Docker instructions, see
[DEPLOYMENT.md](DEPLOYMENT.md). Docker startup after explicit PKI initialization:

```sh
docker compose --profile tools run --rm init-pki
docker compose up -d --build
```

No default accounts exist. Create two fictional accounts in separate browser
profiles, enroll device keys, create a shop, request/accept a connection, and
follow [USER_GUIDE.md](USER_GUIDE.md). Do not use real debts or customer data.

## Genuine prototype screenshots

Fictional accounts only; captured from the running HTTPS application:

![Verified ledger on desktop](docs/evidence/screenshots/verified-ledger-desktop.png)

<img src="docs/evidence/screenshots/verified-ledger-mobile.png" alt="Verified ledger on a narrow mobile viewport" width="300">

## Verify

```sh
uv run pytest backend/tests tests -q
uv run ruff check backend verifier scripts tests
uv run mypy backend/khata --ignore-missing-imports
cd frontend && bun run test && bun run build
```

Independent receipt verification with a **separately trusted** root:

```sh
uv run python verifier/verify_receipt.py receipt.json \
  --root trusted-root.pem --issuer issuing.pem --crl current-crl.pem
```

Fixed local security laboratory and benchmark:

```sh
uv run python scripts/security_lab.py
PYTHONPATH=backend uv run python scripts/benchmark.py
PYTHONPATH=backend uv run python scripts/keystore_demo.py
```

See [TESTING.md](TESTING.md) for reproducibility, actual outputs and unverified
gates. CI files are provided; local success does not imply GitHub Actions ran.

## Repository

```text
backend/             FastAPI, persistence, migrations, PKI, crypto and tests
frontend/            Browser UI, key custody, Web Crypto and trust verification
verifier/            Standalone verifier and public cross-runtime vectors
tests/               Fictional use cases, keystore and browser demonstrations
scripts/             Explicit initialization, fixed lab and benchmarks
docs/                Protocol, evidence, diagrams and report/viva support
assets/              Original vector branding
docker/              Non-root application container builds
.github/workflows/   Verification, dependency/secret checks and image builds
```

## Documentation

[Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) ·
[Cryptography](docs/CRYPTOGRAPHY.md) · [Protocol](docs/PROTOCOL_SPEC.md) ·
[API](API.md) · [Privacy](PRIVACY.md) · [Security policy](SECURITY.md) ·
[Coursework mapping](COURSEWORK_MAPPING.md) ·
[Report and viva](docs/REPORT_AND_VIVA.md) ·
[Use cases](docs/USE_CASES.md).

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
License: [Apache-2.0](LICENSE).
