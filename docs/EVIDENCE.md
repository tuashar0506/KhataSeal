# Engineering delivery report

## Publication update — 2026-12-17

Code was successfully pushed to the public, owner-authorized repository:
**https://github.com/tuashar0506/KhataSeal**.
Local and remote `main` were verified at
`0c6f85d4ee38dd659d65de17507028706ac53d88`.
The documentation update recording this publication follows that commit.
The authentication and workflow-scope blockers described below are historical
and are now resolved. Publication does not imply remote CI passed or that the
remaining master-specification features are complete.

## Scope and repository

Working project: `/home/haddi/KhataSeal`.
Authorized remote: `https://github.com/tuashar0506/KhataSeal.git`.
The GitHub destination must not be described as containing this code until an
authenticated push actually succeeds.

This delivers a functional cryptographic **core prototype**, not the complete
master specification. Incomplete functionality is enumerated in LIMITATIONS.md
and COURSEWORK_MAPPING.md. No complete master completion gate is claimed.

## Running application

- Actual local HTTPS URL: **https://localhost:8443**.
- Caddy serves the production frontend and proxies to loopback API port 8001.
- The development TLS root must be trusted; verification has not been disabled.
- Local deployment is not a public internet deployment.
- Docker service status: **not run**; Docker is unavailable in this environment.

Initialization and reproduction: DEPLOYMENT.md and Makefile. No default accounts
or credentials exist. Register fictional accounts in separate browser profiles,
enroll device keys, create a shop and explicitly accept a connection.

## Settled backend checks — 2026-12-16

```sh
uv run pytest backend/tests tests -q --cov=khata --cov-report=term-missing \
  --cov-report=json:docs/evidence/coverage.json --junitxml=docs/evidence/backend.xml
```

Exit **0**: **34 passed**, 23.79 seconds. Coverage:

| Module | Statement coverage |
|---|---:|
| API | 92% |
| Crypto primitives/protocol helpers | 95% |
| Persistence | 100% |
| PKI | 88% |
| Strict schemas | 92% |
| All `khata` modules | 92% |

Actual output: `evidence/backend-output.txt`; structured observations:
`evidence/backend.xml`, `evidence/coverage.json`.
One upstream Starlette/httpx TestClient deprecation warning remains.

Commands also executed with exit **0**:

```sh
uv run ruff check backend verifier scripts tests
uv run mypy backend/khata --ignore-missing-imports
uv lock --check
```

Ruff uses fatal/error rules, not a comprehensive style audit. Mypy checks
untyped bodies, not strict typing. Core crypto specialist checks and backend
focused evidence are recorded in their source/test documentation.

## Browser integration — genuine HTTPS Chromium observations

Command in this minimal host environment:

```sh
CERTUTIL=/home/haddi/.local/tools/usr/bin/certutil bash scripts/setup_browser_trust.sh
HOME=/home/haddi/KhataSeal/state/browser-home \
  LD_LIBRARY_PATH=/home/haddi/.local/tools/usr/lib/x86_64-linux-gnu \
  KHATA_TEST_URL=https://localhost:8443 \
  KHATA_CHROMIUM=/home/haddi/.cache/ms-playwright/chromium-1259/chrome-linux64/chrome \
  /home/haddi/.local/share/uv/tools/playwright/bin/python tests/browser_workflow.py
```

Exit **0**: **12 checks passed**, **no JavaScript errors**. The TLS root was added
only to a dedicated test-browser NSS database, not the owner's normal/system
trust store. Transaction PKI root fingerprints were separately compared with
the locally provisioned public root file before enrollment.

Observed workflow:

- Two fictional accounts register through the actual UI.
- Both browsers generate keys and complete both possession proofs.
- Shop creation, invitation and explicit customer acceptance succeed.
- Credit NPR 1,250.50 encrypts, is reviewed and mutually approved.
- Both browsers independently verify/decrypt the ledger and calculate the balance.
- A rejected NPR 100.00 request leaves the balance unchanged.
- A partial repayment NPR 250.50 produces a verified NPR 1,000.00 balance.
- Repeated approval leaves exactly two finalized records and sequence two.
- Mobile navigation opens/closes; no horizontal document overflow is observed.
- Light/Dark/System, live OS appearance changes and persisted English/Nepali work.
- The standalone Python CLI verifies the browser-produced receipt and rejects
  ciphertext modification without accessing the application database.
- Receipt download and local browser file verification succeed; altered data fails.

Structured evidence: `evidence/browser.json`.
Real synthetic-account screenshots:

- `evidence/screenshots/verified-ledger-desktop.png`
- `evidence/screenshots/verified-ledger-mobile.png`
- `evidence/screenshots/appearance-dark.png`

This does not establish linguistic completeness, a full WCAG audit, all mobile
devices or all requested pages.

## Frontend checks

The current exact build/test outputs and package versions are recorded in
`frontend/TEST_RESULTS.md`. TypeScript strict-mode build and Vitest execute
against real Web Crypto and Python interoperability fixtures.
Final Vitest run: exit **0**, **34 tests passed**; JUnit evidence:
`evidence/frontend.xml`. Final build succeeded with a non-fatal approximately
564 kB JavaScript chunk warning.
The targeted Help/privacy browser smoke also passed English/Nepali navigation
and return to authentication, with **no external requests or CSP violations**:
`evidence/help-browser.json`.
No remote CI execution is claimed.

## TLS and forward secrecy

Actual `openssl s_client -brief` connection to localhost:8443 with an explicitly
trusted development root returned exit **0**:

- TLS **1.3**.
- Cipher **TLS_AES_128_GCM_SHA256**.
- Ephemeral peer key **X25519, 253 bits**.
- Certificate verification **OK**.

Without the trusted root, verification returned exit **1**, unable to get local
issuer certificate. The sanitized reports exclude session tickets/PSKs:
`evidence/tls-handshake.txt`, `evidence/tls-untrusted.txt`.
Validated Caddy configuration exited **0**. No certificate bypass was used.
This establishes local live-session forward secrecy, **not archive forward secrecy**.
The final configuration explicitly binds loopback and permits HTTP/1.1 and HTTP/2
only (HTTP/3/QUIC disabled); TCP TLS 1.3 early-data processing is not enabled.
Adapted configuration assertions are retained in `evidence/tls-config.json`.
Nine real HTTPS cookie/header checks passed, including HttpOnly/Secure session
cookies, SameSite Strict, CSRF cookie attributes, HSTS, CSP, no-store and nosniff:
`evidence/security-headers.json`.

## Defensive laboratory, keystore and use cases

- `scripts/security_lab.py`: exit **0**, 30 actual pytest observations, retained in
  `evidence/security-lab.json`. Fixed local synthetic tests only; no arbitrary
  command/target/parameter surface. Not all 28 master laboratory scenarios.
- Three fictional API/crypto use cases: **3 passed**; `evidence/usecases.xml`.
- PKCS#12 password-protected synthetic keystore: **1 passed**;
  `evidence/keystore.xml`. Correct-password round trip and wrong-password rejection.
- Browser keystore mutation and interoperability tests are genuine Vitest assertions.

## Performance

`PYTHONPATH=backend .venv/bin/python scripts/benchmark.py` exited **0** with 25
iterations per operation. Warm-key synthetic median times:

| Operation | Median |
|---|---:|
| AES encryption plus two RSA wraps | 0.4864 ms |
| One-recipient unwrap and decryption | 1.9977 ms |
| P-256 signing | 0.0719 ms |
| P-256 verification | 0.1626 ms |

Environment: CPython 3.13.5, Linux x86_64, Intel Core i7-11375H @ 3.30GHz.
Hardware/environment and p95 observations: `evidence/benchmark.json`.
No database/network/browser load-capacity claim follows from this microbenchmark.

## Audits and history

- Locked Python production dependency audit: exit **0**, no known vulnerabilities
  reported (`evidence/python-audit.json`). The initial attempt failed because
  system ensurepip was unavailable; the corrected fully pinned
  `--no-deps --disable-pip` audit succeeded.
- `bun audit --json`: exit **0**, no reported advisories (`evidence/frontend-audit.json`).
- 28 initial secret-detector findings were individually reviewed as public
  cryptographic vectors, labels, example placeholders or fictional test literals.
  Three additional symbolic test-detector hashes were subsequently reviewed.
  Exact hashes/reasons are retained in `.secrets.baseline`; new findings fail.
  See SECRET_REVIEW.md. Runtime secrets/databases remain ignored.
- Private-key material must still be excluded by review; a clean scanner is
  not a guarantee that no secret can exist.

## Failures investigated and repaired

1. Missing interpreter/tooling: installed user-local uv/Node/Git/gh and required
   browser libraries without overwriting unrelated files or needing sudo.
2. Browser certificate chain/account/CRL validation was initially incomplete:
   implemented and exercised with real PKI, wrong-root and mutation tests.
3. UI challenge HTTP verb, connection-state field and base64 decoding mismatch:
   fixed; actual browser enrollment succeeds.
4. A real-network database commit-order race was hidden by in-process TestClient:
   function-scoped dependencies now finish commits before responses. A genuine
   Uvicorn/TCP test uses a deterministic commit barrier and immediate follow-ups.
5. Balance initialization, unsupported reversals and overpayment handling:
   fail-closed integer business rules and independently verified calculations.
6. Late UI loads could discard an open form or retain another account's data:
   preserve UI flags, ignore stale account responses, clear data on sign-out.
7. Nepali document language was lost on reload because the initialization event
   preceded its listener: fixed with explicit initialization regression tests.
8. Browser-test selector/transition timing failures were corrected without
   weakening the financial assertions or inserting arbitrary sleeps.
9. Floating display division lost one paisa at the maximum allowed safe integer:
   exact BigInt quotient/remainder formatting now preserves every paisa; boundary
   unit tests cover the actual failure.
10. A fictional contact link was replaced by actual bilingual help/privacy
    navigation. The CSP-blocked external font request was removed without
    widening the policy; production uses local/system font fallbacks.

## Remaining gates

| Gate | Actual status |
|---|---|
| Functional | Core two-party workflow verified locally; full page/feature scope incomplete |
| Cryptographic | Core controls verified; assisted recovery/corrections/checkpoint UX incomplete |
| UX | Core responsive/theme/locale flows verified; full localization/accessibility scope incomplete |
| Engineering | Backend/frontend/build checks verified; Docker/PostgreSQL/remote CI not executed |
| Coursework | Mapping, use cases, evidence and viva support supplied; full matrix not complete |
| GitHub delivery | Public repository pushed successfully; remote commit verified |

## Historical delivery blocker — 2026-12-16 (resolved 2026-12-17)

Verified implementation commit: `6824060`
(`Deliver verified browser encryption workflow, responsive UI and coursework evidence`).
The working tree was clean after committing. Prior incremental commits are
`6eea1ee` (foundation) and `8fd7538` (cryptographic backend).

`git ls-remote origin` exited **0**. The actual push
`GIT_TERMINAL_PROMPT=0 git push -u origin main` exited **128**:

```text
fatal: could not read Username for 'https://github.com': terminal prompts disabled
```

`gh auth status` confirms no authenticated GitHub host. **No code push succeeded.**
The owner must authenticate outside source control:

```sh
cd /home/haddi/KhataSeal
gh auth login --hostname github.com --git-protocol https --web
gh auth setup-git
```

Do not paste tokens into chat or commit credentials. After authentication, push
the existing verified `main` branch normally; do not force-push or replace
unrelated remote history.

Recommended next work: recoverability policy and key rotation, signed corrections
and disputes, secure administrator workflows, full Nepali review/accessibility
audit, isolated browser laboratory, safe QR/PWA implementation, then PostgreSQL,
Docker and backup/restore validation before any broader deployment.
