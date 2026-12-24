# Known limitations and incomplete scope

**Do not use this prototype for real financial obligations.** It is not audited,
production-ready, legally certified or a bank/payment service.

## Implemented trust boundaries

- Enrollment uses fictional account identities, not verified legal identity.
- The private CA is trusted to bind keys correctly. Misissuance and malicious
  initial enrollment can defeat identity claims. There is no transparency log.
- First browser delivery trusts the deployed application and HTTPS. A persistent
  public root fingerprint detects later unexpected root changes, not malicious
  initial delivery. Independent verification needs separately trusted anchors.
- Malicious application JavaScript, compromised endpoints, unlocked devices and
  stolen keys can defeat E2EE and signature intent.
- Ciphertext protects financial payloads, not participant relationships, timing,
  ciphertext size or account metadata.
- The server verifies envelope authorization, not encrypted amount correctness.
  Client business rules and full-chain verification are essential.
- The hash chain is tamper-evident, not an immutable database. Tail deletion needs
  independently retained heads/checkpoints. All independent evidence can be lost.
- Receipts carry a timestamp signed by a platform key, so later expiry or
  revocation of a participant certificate does not invalidate them. This is not an
  independent timestamp authority: whoever holds that key could backdate, and a
  participant key stolen before it is revoked can produce validly timestamped entries.
- Receipts without a timestamp are still judged on current certificate status.
  A current CRL and unexpired CA certificates are always required.
- TLS ephemeral exchange protects network sessions, not long-term RSA archives.
- Signed agreement does not prove cash transfer, delivery or repair quality.

## Scope gaps

The following requested capabilities are absent or incomplete; their presence
must not be inferred from menus, schemas, tests or documentation:

- Full administrator account/recovery/configuration/health/statistics surfaces.
- Lost-key assisted recovery, automatic certificate renewal, multi-device
  synchronization, robust rotation and historical encryption-key selection.
- Mutually signed correction/replacement/reversal workflows and disputes.
  The current financial UI rejects unsupported reversal interpretation.
- Comprehensive notification centre, preferences synchronization and complete
  account data export.
- Full secondary public pages, help-centre content and error-route system.
- Full English/Nepali localization and fluent Nepali review.
- WCAG 2.2 AA audit, screen-reader audit, high-contrast/large-text modes and
  comprehensive mobile/browser/device matrix.
- Fully demonstrated QR-camera workflow and installable offline PWA behavior,
  unless explicitly established in the final evidence document.
- Signed checkpoint user export and independent trusted timestamp evidence.
- All 28 laboratory scenarios and an isolated administrator laboratory UI.
- Paginated large-history APIs, production indexes/load testing, global rate
  limiting, operational monitoring and audited retention policy.
- PostgreSQL-runtime concurrency, Docker image/build/startup validation and
  backup/restore rehearsal in this environment.
- Executed remote GitHub Actions or verified public internet deployment.

The UI uses native validation, credentialed fetch and in-app React state rather
than the requested React Hook Form/schema library, TanStack Query and React
Router stack. It uses custom CSS tokens instead of Tailwind/shadcn.
ESLint/Prettier coverage is not claimed without actual commands.
Python linting currently checks fatal/error rules, not comprehensive formatting.

## Deployment concerns

Only synthetic local SQLite execution is established by backend tests.
PostgreSQL configuration and migrations exist but require actual deployment
verification. Rate limits are process-local and keyed by immediate peer IP;
behind a proxy this may throttle all users together and is not a global defense.
The demo CRL requires operator renewal every seven days. Issuing-CA revocation
under the root is not implemented. CA keys are software-encrypted, not in an HSM.

Root private material must be kept outside runtime and moved offline. Keeping
an encrypted root on the same host is only a demonstration boundary. Container
configuration is not equivalent to a hardened publicly exposed deployment.

## Completion gates

No master completion gate is marked fully passed. Individual verified controls
are mapped in COURSEWORK_MAPPING.md. `docs/EVIDENCE.md` distinguishes successful
commands from blocked or unexecuted checks.
