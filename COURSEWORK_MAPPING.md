# ST6051CEM traceability

Status applies to the stated implementation scope, not every sentence of the
master specification. Evidence is local; GitHub CI, Docker and PostgreSQL
deployment results must not be inferred from configuration files.

| Coursework requirement | Implementation location | Security mechanism | Relevant test | Demonstration evidence | Implementation status | Known limitations |
|---|---|---|---|---|---|---|
| Open-source cryptographic tool | LICENSE, backend/, frontend/, verifier/ | Apache-2.0 source license | Repository inspection | Public GitHub repository and verified remote commit | Implemented and verified | Prototype feature scope remains incomplete |
| PKI | backend/khata/pki.py | Offline root and issuing CA | test_pki.py | backend.xml | Implemented and verified | Private synthetic enrollment; no legal identity |
| Secure key generation | crypto.py, frontend/src/crypto.ts | Library CSPRNG, P-256/RSA-3072 | test_crypto.py, crypto.test.ts | Backend and frontend tests | Implemented and verified | Endpoint randomness/OS trusted |
| Secure private key storage | frontend/src/crypto.ts | PBKDF2-SHA256 + AES-GCM IndexedDB backup | crypto.test.ts | Frontend unit evidence | Implemented and verified | Software keystore, no hardware isolation |
| Password-protected keystore | scripts/keystore_demo.py | Encrypted PKCS#12 | test_keystore_demo.py | keystore.xml | Implemented and verified | Synthetic demo, not server escrow |
| Certificate issuance | pki.py, app.py enrollment | Both-key possession proofs | test_api.py | backend.xml | Implemented and verified | One active pair per account |
| Certificate validation | pki.py, frontend/src/trust.ts | Pinned root, chain, account OID, usage, time, CRL | test_pki.py, trust.test.ts | Backend/frontend results | Implemented and verified | Current-time trust only |
| Key/certificate revocation | pki.py, app.py revoke | Signed challenge, pair revocation, locked CRL update | test_api.py, test_pki.py | backend.xml | Implemented and verified | No lost-key administrator workflow or issuer-revocation service |
| Digital signatures | crypto.py, crypto.ts | ECDSA P-256 / SHA-256 / P1363 | crypto tests, vectors.json | Cross-runtime tests | Implemented and verified | Compromised key can authorize fraud |
| Signature verification of receipts | verifier/verify_receipt.py | Both signatures and independent trust anchor | test_pki.py, trust.test.ts | backend.xml | Implemented and verified | Current revocation/expiry can prevent old receipt trust |
| Asymmetric cryptography | crypto.py, crypto.ts | RSA-3072 OAEP-SHA256 and ECDSA | Hybrid/interoperability tests | Unit results | Implemented and verified | Archives not forward-secret |
| Symmetric encryption | crypto.py, crypto.ts | AES-256-GCM / fresh random key and nonce | Tamper/interop tests | Unit results | Implemented and verified | Browser/OS trusted |
| Hybrid encryption | crypto.py, crypto.ts | Same data key, two OAEP wraps, key commitment | test_crypto.py, crypto.test.ts | Cross-runtime decrypt test | Implemented and verified | Server cannot enforce encrypted amounts |
| Certificate-based authentication | app.py enrollment and authorization | Session plus certificate-bound signed operations | test_api.py | backend.xml | Implemented and verified | Ordinary login is not mTLS or legal identity |
| Unauthorized signing prevention | app.py, browser keystore | Possession, participant bindings, explicit approval | test_api.py | backend.xml | Implemented and verified | Malicious delivered JS outside model |
| MITM mitigation | Caddyfile, Caddyfile.local | TLS 1.3, trust-store verification, secure cookies | Real trusted/untrusted handshake and HTTPS browser | tls-handshake.txt, tls-untrusted.txt, browser.json | Implemented and verified | Local deployment only; no public deployment |
| Replay mitigation | app.py, database.py | Expiring IDs, signed head, CAS, unique sequence | API replay and concurrent tests | backend.xml | Implemented and verified | PostgreSQL concurrency not executed |
| Forward secrecy | Caddyfile.local | TLS 1.3 ephemeral X25519 transport exchange | Actual OpenSSL handshake | tls-handshake.txt | Implemented and verified | Local live sessions only; no archive FS |
| Multiple-user demonstration | tests/test_usecases.py | Distinct users and keys | Three parameterized cases | usecases.xml | Implemented and verified | API-level demonstrations |
| Controlled security simulations | scripts/security_lab.py | Fixed local synthetic pytest allowlist | 30 observed cases | security-lab.json | Partially implemented | CLI only; not all 28 requested scenarios |
| Hash-linked ledger | app.py, verifier/verify_receipt.py | SHA-256 linked sequence + independent head | Ledger/head/checkpoint tests | backend.xml | Implemented and verified | All-copy loss/tail deletion need external evidence |
| Signed checkpoints | schemas.py, verifier/verify_receipt.py | Participant-signed head statement | test_pki.py | backend.xml | Partially implemented | Verifier/test support; no complete user export workflow |
| Client-verified financial balances | frontend/src/ledger.ts, ui.tsx | Verified receipts, decrypt, integer arithmetic | tests/browser_workflow.py, ledger.test.ts | browser.json | Implemented and verified | Reversals fail closed, no correction UI |
| Recovery and rotation | Browser encrypted backup import/export | Password protection and key-account matching | Unit/browser evidence | frontend/TEST_RESULTS.md | Partially implemented | No assisted recovery, renewal or multi-device protocol |
| Three real-world use cases | tests/test_usecases.py, docs/USE_CASES.md | Grocery, wholesale, repair dual-authorized entries | 3 real API tests | usecases.xml | Implemented and verified | Does not witness goods/cash |
| Code documentation | docs/, root guides | Protocol, trust model, threat mapping | Documentation inspection | Local documentation | Implemented but not fully verified | Needs final student/operator review |
| Unit/integration testing | backend/tests, frontend/src/*.test.ts | Positive and mutation assertions | Pytest and Vitest | Machine-readable reports | Implemented and verified | Not independent audit or full WCAG testing |
| CI/CD | .github/workflows/ci.yml | Least workflow permission; pinned actions | Workflow inspection | Local files only | Implemented but not fully verified | Remote Actions not executed |
| Dependency/security auditing | CI, docs/evidence/python-audit.json | Pinned locks and vulnerability scanning | pip-audit | Python audit report | Partially implemented | Scanner availability not proof of absence of vulnerabilities |
| Docker deployment | docker/, docker-compose.yml | Isolated services, non-root app, named volumes | Docker build/run required | No Docker runtime evidence | Implemented but not fully verified | Docker unavailable here |
| English/Nepali and appearance | frontend/src/i18n.ts, style.css | Locale resources; Light/Dark/System | Locale parity unit test | Frontend tests | Partially implemented | Not all prose localized; fluent review outstanding |
| Accessibility/PWA/QR | frontend/ | Semantic forms and responsive UI | Browser testing scope varies | docs/EVIDENCE.md | Partially implemented | No full WCAG audit; see current feature omissions |
| Public repository | https://github.com/tuashar0506/KhataSeal | Owner-authorized publication | Successful git push and matching local/remote main | docs/EVIDENCE.md publication update | Implemented and verified | Publication does not establish CI success or production readiness |
