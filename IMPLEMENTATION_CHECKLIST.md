# Implementation and evidence checklist

Statuses are provisional until commands and results appear in docs/EVIDENCE.md.

- [ ] Foundations: repository, dependency locks, persistence, auth, shell
- [ ] Cryptography: private CA, possession proofs, strict envelopes, hybrid encryption
- [ ] Workflows: accepted connections, dual approval, atomic linked ledger
- [ ] Independent trust: receipts, standalone verifier, revocation, checkpoints
- [ ] UX: brand, English/Nepali, appearance, keyboard/mobile, QR, keystore
- [ ] Validation: backend, frontend, cross-runtime, browser workflow, tamper tests
- [ ] Delivery: deployment files, threat model, coursework mapping, honest limitations
- [ ] Run application and inspect health
- [ ] Commit; inspect secrets; publish privately if authorized credentials exist

## Verification plan

Backend owner tests certificate trust/usage/status, envelope mutation, authorization,
CSRF, replay and ledger finalization with temporary databases. Frontend owner tests
canonicalization, Web Crypto interoperability, preferences and translation parity.
Orchestrator validates integrated browser workflow, build/type checks and artifacts;
records precise commands, exit codes and unmet gates. No external-target testing.
