# Student report and demonstration preparation

This is supporting material, not a submission written on the student's behalf.
Explain the implementation independently and cite the exact evidence you collect.

## Suggested 2,500-word structure

| Section | Suggested words | Evidence to discuss |
|---|---:|---|
| Problem, aim and scope | 250 | Nepal Udhar context; fictional identities; non-bank scope |
| Architecture and trust model | 350 | ARCHITECTURE.md, data-flow boundaries |
| Cryptographic choices and alternatives | 550 | ECDSA vs RSA signatures; RSA-OAEP vs ephemeral ECDH; GCM vs CBC; private PKI |
| Implementation and key lifecycle | 450 | Enrollment, separate keys, keystore, revocation, approval atomicity |
| Testing and results | 400 | Real command output; negative tests; integration and missing evidence |
| Three use cases | 250 | Fictional transaction sequence; not proof of physical delivery |
| Limitations and conclusion | 250 | Malicious frontend, metadata, no archive FS, enrollment trust |

Never invent successful tests or claim a grade. Tie every implementation claim to
a location and an observed result in COURSEWORK_MAPPING.md.

## Video outline

1. Introduce security problem and prototype limitations.
2. Register two fictional accounts; generate separate browser keys.
3. Show certificate inspection and key backup.
4. Connect customer and shop with explicit acceptance.
5. Propose encrypted credit; inspect server payload without plaintext.
6. Review on customer device, explicitly approve; download receipt.
7. Show repayment and client-verified balance.
8. Verify exported receipt with a separately supplied root.
9. Run fixed synthetic tamper tests and show actual failures being rejected.
10. Explain revocation, checkpoint truncation limits and unimplemented work.

## Evidence checklist

- [ ] Capture app, version/commit, environment and startup log.
- [ ] Capture both account views and explicit amount confirmation.
- [ ] Capture browser stored encrypted keystore, never unlocked secrets.
- [ ] Capture signed receipt verification and intentionally modified receipt rejection.
- [ ] Capture certificate trust, expiration/revocation results.
- [ ] Capture tests, exit codes, durations, unresolved failures.
- [ ] Capture English/Nepali, each appearance option and mobile view.
- [ ] Capture genuine Docker health only if Docker actually ran.
- [ ] Verify repository visibility/accessibility before coursework submission.

## Viva questions and explanations

**Why separate signing and encryption keys?** Different usages, algorithms and
lifecycle requirements; compromise effects are easier to reason about.

**Why RSA-3072 OAEP?** Wraps a small random AES key using SHA-256 and MGF1,
not large payloads. It has no archive forward secrecy.

**What does ECDSA prove?** Authorization by a holder of a private key over the
signed transcript, under the certificate enrollment assumptions—not legal
identity or physical payment. Browser P1363 and Python DER encodings must agree.

**Why AES-GCM?** Provides authenticated encryption. Nonce reuse under a key is
catastrophic; use fresh keys and secure random nonces. AAD authenticates metadata.

**What does PKI add?** Trusted binding of keys, identities and allowed usage.
A chain to an arbitrary self-supplied root is not meaningful independent trust.

**What does revocation mean?** An issuer says a certificate should no longer
authorize new work. Offline status may be stale; unsigned dates cannot establish
that an old signature predates compromise.

**How is replay prevented?** Unique IDs, expiration, participant binding,
single finalization and signed sequence/head references—not just timestamps.

**Does TLS forward secrecy protect archived records?** No. Ephemeral TLS keys
protect past network sessions; retained RSA-wrapped data keys remain vulnerable
to later compromise of the recipient RSA private key.

**Is the ledger immutable?** No. Hash linkage detects modifications/gaps;
independent checkpoints are required for tail deletion detection. All evidence
can be destroyed if every independent copy is lost.

**Can the backend check balances?** Not without plaintext. Authorized clients
must verify, decrypt, validate business rules and compute integer balances.

## Standards and primary references

- RFC 8785, JSON Canonicalization Scheme: https://www.rfc-editor.org/rfc/rfc8785
- RFC 5280, X.509 / CRL profile: https://www.rfc-editor.org/rfc/rfc5280
- RFC 8446, TLS 1.3: https://www.rfc-editor.org/rfc/rfc8446
- Web Cryptography: https://www.w3.org/TR/WebCryptoAPI/
- Python cryptography: https://cryptography.io/en/latest/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
