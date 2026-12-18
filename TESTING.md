# Verification and reproducibility

Use fictional data only. Tests create temporary keys/databases; never run a reset
against a real database. Commands below report their actual exit codes. Existing
evidence is not a certification, deployment proof or guarantee of no vulnerabilities.

## Backend and use cases

```sh
uv sync --frozen
uv run pytest backend/tests tests \
  -q --cov=khata --cov-report=term-missing
uv run ruff check backend verifier scripts tests
uv run mypy backend/khata --ignore-missing-imports
uv lock --check
```

The backend checks actual signatures, encryption, certificates, authorization,
CSRF, replay, revocation and competing finalization. `test_usecases.py` checks
three fictional financial sequences with independent decryption and exact
integer balances. `test_keystore_demo.py` checks a real password-protected
PKCS#12 round trip and incorrect-password rejection.

Important: in-process TestClient can mask post-response dependency cleanup
races. A real TCP Uvicorn/httpx regression test exercises database commit ordering;
the Chromium workflow exercises the actual browser/network/API boundary.

## Frontend

```sh
cd frontend
bun install --frozen-lockfile
bun run test
bun run build
```

Vitest uses real Web Crypto, Python-generated public vectors and synthetic
Python PKI fixtures. It tests canonical bytes, raw ECDSA interoperability,
browser→Python hybrid decryption, wrong keystore passwords, account/usage/root
substitution, signature/ciphertext tampering, stale CRLs and ledger consistency.
TypeScript runs during build. Locale key parity does not establish translation
quality or complete localization.

### Session and invitation UI regressions

With Playwright and Chromium available in a separate tool environment, start a
loopback Vite instance in one terminal:

```sh
cd frontend && bun run dev --host 127.0.0.1 --port 5174 --strictPort
```

Then, from the repository root:

```sh
uv run --no-project --with playwright python frontend/tests/browser-regressions.py
```

Use `--browser /path/to/chromium` for an existing browser installation and
`--output /path/to/evidence` to retain screenshots and the JSON report. This
script uses mocked API responses to check three deterministic UI scenarios:
invalidating a pending invitation preview, signing out after a server session
expires, and receiving an old session-check failure after a successful sign-in.
It creates no server accounts and is not an end-to-end authentication or
cryptographic verification test.

## Real Chromium workflow

Start the local app using DEPLOYMENT.md. Install Playwright in a separate tool
environment:

```sh
uv tool install playwright
playwright install chromium
# Install browser OS dependencies using your normal trusted package process.
uv tool run --from playwright python tests/browser_workflow.py
```

If the tool runner does not expose its Python interpreter, run the script using
a virtual environment with Playwright installed. It creates fresh fictional
accounts and never deletes a database. Override `KHATA_TEST_URL` only with a
loopback HTTP/HTTPS application origin. For an explicitly installed Chromium,
set `KHATA_CHROMIUM` to its actual executable path.

HTTPS tests require a correctly trusted local Caddy development CA. They must
not set `ignore_https_errors` or certificate-bypass flags. In this workspace an
isolated test-only NSS trust store is used, not the owner's normal trust store.
`bash scripts/setup_browser_trust.sh` provisions that dedicated store after
starting Caddy (requires `certutil`). Run the browser process with
`HOME="$PWD/state/browser-home"` and `KHATA_TEST_URL=https://localhost:8443`.
`KHATA_TEST_TRUST_ROOT` selects the independently read **transaction PKI public**
root file for fingerprint comparison; default is `state/ca/root.pem`.

The script checks UI registration, device enrollment, accepted connections,
encrypted credit, explicit customer approval/rejection, repayment, local balances,
repeat finalization and mobile overflow. It retains sanitized observations and
real screenshots under `docs/evidence/`. This is not an exhaustive WCAG audit.

## Fixed defensive laboratory

```sh
uv run python scripts/security_lab.py
```

No arbitrary targets, shell commands or test selection arguments are accepted.
The report is derived from genuine pytest JUnit observations. A passing case
means its assertions held, not that every threat in the master prompt is covered.
The laboratory is currently a CLI, not a secured administrator browser surface.

## Dependency and secret checks

```sh
uv export --frozen --no-dev --no-hashes --format requirements-txt > /tmp/khata-requirements.txt
uvx pip-audit -r /tmp/khata-requirements.txt --no-deps --disable-pip
cd frontend && bun audit
```

The requirement export is fully locked, so audit skips dependency re-resolution.
Secret scans must include staged source and relevant history but exclude private
runtime directories from publication. Review public cryptographic test-vector
entropy findings individually; never hide a private key as a “test vector.”

## Evidence interpretation

See `docs/EVIDENCE.md` for settled results and current completion gates.
`backend/TEST_RESULTS.md` and `frontend/TEST_RESULTS.md` record specialist checks;
machine-readable files in `docs/evidence/` retain observations. Old coverage or
test counts must be replaced after relevant code changes. Unchanged independent
evidence, such as TLS handshake configuration or public cryptographic vectors,
can be reused.
