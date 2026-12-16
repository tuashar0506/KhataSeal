# Backend validation evidence

## Live-response transaction regression (latest validation)

Fixed all DB dependencies and authenticated consumers to explicit FastAPI
`scope="function"`: commit/rollback now completes before response transmission,
rather than after the client can receive success and issue a dependent request.
No application sleeps or retries were added.

`backend/tests/test_live_api.py` starts real Uvicorn on an ephemeral TCP socket.
httpx disables keepalive to force independent immediate follow-up connections.
A test-only `before_commit` barrier proves that the challenge HTTP response stays
unavailable until commit is released. It then exercises immediate register/me,
shop/read, connection/read/accept/ledger, and five challenge/encryption-challenge
chains. This regression is not covered merely by TestClient cleanup behavior.

Latest commands after this fix:

- `.venv/bin/pytest backend/tests -q`: exit 0, **28 passed**, 18.45s.
- `PYTHONPATH=.:backend .venv/bin/pytest backend/tests tests -q`: exit 0,
  **32 passed**, 21.57s, including root use-case tests.
- `.venv/bin/ruff check backend/khata/app.py backend/tests/test_live_api.py`:
  exit 0.
- `/home/haddi/.local/bin/uv run mypy backend/khata --ignore-missing-imports`:
  exit 0, seven files.

Both passing suites retain the upstream TestClient deprecation warning.
An initial `.venv/bin/pytest backend/tests tests -q` without root `PYTHONPATH`
failed collection (root tests import `scripts` and `backend`); the explicit
`PYTHONPATH=.:backend` command above corrected invocation without changing imports.
The first new live-test run failed because its gate filtered `session.new`
after the endpoint had flushed; the test-only gate was corrected to gate the
isolated request's commit. Application function-scope changes were unchanged.
The earlier coverage numbers below predate this regression fix.

Executed 2026-12-15 in `/home/haddi/KhataSeal`, Linux, CPython 3.13.5,
uv 0.13.15. These are local test results, not a production security assessment.

## Commands and results

- `/home/haddi/.local/bin/uv sync`: exit 0; root `.venv` and `uv.lock` created.
- `/home/haddi/.local/bin/uv lock --check`: exit 0; 45 resolved packages.
- `.venv/bin/pytest backend/tests/test_api.py --cov=khata.app --cov=khata.database --cov-report=term-missing -q`:
  exit 0, **6 passed**, 14.29s. App 91%, database 100%, combined 93% statement coverage.
  One upstream Starlette warning: its httpx TestClient integration is deprecated.
- `/home/haddi/.local/bin/uv run mypy backend/khata --ignore-missing-imports`:
  exit 0, seven source files. Config enables `check_untyped_defs`; this is not strict typing.
- `.venv/bin/ruff check backend/khata/app.py backend/khata/database.py backend/khata/main.py backend/tests/test_api.py backend/migrations`:
  exit 0. Focused fatal syntax/undefined-name rules E9/F63/F7/F82, not a full style audit.
- Fresh migration: `DB_PATH="$(mktemp -p /tmp/opencode khataseal-schema-XXXXXX.db)"`;
  `DATABASE_URL="sqlite:///$DB_PATH" .venv/bin/alembic -c backend/alembic.ini upgrade head`;
  same environment with `alembic ... current`: both exit 0, `0001 (head)`.
  sqlite3 inspection exit 0 confirmed accounts, certificates, challenges, connections,
  security_events, sessions, shops, transactions and alembic_version tables.

Dependencies checked against official `https://pypi.org/pypi/{name}/json` metadata,
then resolved/locked with uv: FastAPI 0.168.1, SQLAlchemy 2.1.10, argon2-cffi 25.1.0,
cryptography 51.0.1, Pydantic 2.14.4, uvicorn 0.57.0, Alembic 1.20.1,
rfc8785 0.1.4, psycopg 3.3.10, httpx 0.29.0, pytest 9.2.0,
ruff 0.17.7, mypy 2.4.1, pytest-cov 7.1.0.

## Exercised controls

Real temporary SQLite DB and generated encrypted issuing CA/offline root per test.
Real P-256 signatures, RSA-3072 encryption proof, encrypted AES transaction.

- Registration, Argon2 verification, login failure, CSRF, origin, logout, session
  expiration and revocation, secure identity views.
- Intended-customer acceptance; cross-account transaction/ledger denials.
- Both enrollment proofs: valid, invalid, challenge reuse and wrong-account checks.
- Strict envelope unknown-field rejection, signed stale-head rejection, expiry,
  both transaction signatures, customer-only approval, idempotent submission/approval.
- Device-pair revocation blocks pending approval and active directory lookup.
- Receipt and persisted ciphertext contain no submitted plaintext description/amount.
- Concurrent competing approvals consume exactly one head: one 200, one 409,
  exactly one finalized sequence. Head CAS plus unique ledger/final-sequence.
- Reject/cancel do not finalize; finalized state cannot be cancelled.
- Request byte cap, process-local rate limit; exact public-origin configuration
  accepts `https://localhost`, rejects attacker and unconfigured Vite origin.
- Security device/certificate/session lists and persisted enrollment/session events.

## Runtime boundary and limitations

Entrypoint: `PYTHONPATH=backend uv run uvicorn khata.main:app`.
Run `uv run alembic -c backend/alembic.ini upgrade head` before startup.
Environment: `DATABASE_URL`, `KHATA_STATE_DIR`, `KHATA_CA_PASSWORD`,
`KHATA_SECURE_COOKIES` (default `true`, explicit local `false`), optional
`KHATA_ORIGIN` (exact public origin; absent means request base URL).
PKI initialization is explicit through `initialize_pki`; the runtime directory
must never contain the root private key. No default credentials or embedded secrets.

PostgreSQL runtime/concurrency and Docker were **not run** (no local services/tools).
SQLAlchemy supports PostgreSQL configuration, but only SQLite execution is evidenced.
Frontend/browser/full integration and crypto-lane tests belong to their respective
owners and are not claimed here. Rate limits are process-local by peer IP, not
distributed and not proxy-header-trusting. One active device pair per account.
No identity vetting, recovery/admin, independent TSA, or server plaintext financial
validation. Server finalization evidence is not an independent timestamp.
