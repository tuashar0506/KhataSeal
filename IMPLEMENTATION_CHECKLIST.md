# Implementation and evidence checklist

Actual command evidence is in docs/EVIDENCE.md; full master scope is not complete.

- [x] New repository and dependency locks; SQLite schema migration
- [x] Sessions, Argon2id, CSRF, object authorization and basic application shell
- [x] Offline root / encrypted issuer, two-key possession and strict envelopes
- [x] AES-GCM/RSA-OAEP, canonical P-256 signatures and cross-runtime vectors
- [x] Accepted connections, credit/repayment, rejection and atomic linked ledger
- [x] Independent receipt CLI and browser verification; revocation/CRL concurrency
- [x] Browser encrypted keystore and genuine password-protected PKCS#12 demo
- [x] Client-verified/decrypted integer balances and fail-closed business rules
- [x] Original SVG branding, responsive interface, locale/theme persistence
- [x] Backend/frontend/unit/mutation tests and actual HTTPS Chromium workflow
- [x] Real TLS 1.3/X25519 handshake and invalid trust rejection
- [x] Threat model, deployment files, user/report guides and coursework matrix
- [x] Running local application and observed health
- [x] Incremental local commits; runtime secrets excluded and scanner review
- [ ] Full corrections/disputes, key recovery/rotation and administrator workflows
- [ ] QR approval camera workflow and safe installable offline PWA
- [ ] Complete Nepali localization/fluent review and full accessibility audit
- [ ] PostgreSQL/Docker runtime, restore rehearsal and remote CI execution
- [x] Authenticated push to the owner-authorized public tuashar0506/KhataSeal repository; remote commit verified

## Verification plan

Backend owner tests certificate trust/usage/status, envelope mutation, authorization,
CSRF, replay and ledger finalization with temporary databases. Frontend owner tests
canonicalization, Web Crypto interoperability, preferences and translation parity.
Orchestrator validates integrated browser workflow, build/type checks and artifacts;
records precise commands, exit codes and unmet gates. No external-target testing.
