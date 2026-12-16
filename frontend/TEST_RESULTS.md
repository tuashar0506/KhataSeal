# Frontend validation

Commands run from `frontend/` (PATH prefixed with `/home/haddi/.local/bin:/home/haddi/.bun/bin`):

```text
$ bun run build
$ tsc -b && vite build
vite v8.4.3 building client environment for production...
✓ 2460 modules transformed.
dist/index.html                   0.50 kB │ gzip:   0.34 kB
dist/assets/index-BMxzx9aL.css   14.14 kB │ gzip:   3.95 kB
dist/assets/index-B9TTKrRs.js   563.81 kB │ gzip: 163.04 kB
(!) Some chunks are larger than 500 kB after minification.
[INEFFECTIVE_DYNAMIC_IMPORT] src/crypto.ts is dynamically imported by src/ui.tsx but also statically imported by src/ledger.ts, src/trust.ts, src/ui.tsx, dynamic import will not move module into another chunk.
✓ built in 563ms

$ bun run test
vitest run
Test Files  4 passed (4)
Tests       34 passed (34)
Duration    2.78s
```

Unit coverage includes Python-generated canonicalization/signature/record-hash vectors, browser PKI/receipt/ledger verification and tampering cases, integer-paisa business rules and stale-head rejection, and English/Nepali key parity. Backend API and full Chromium transaction-flow testing are not claimed here; the orchestrator owns integrated workflow validation.

## Scope notes

- Trust on first use pins the SHA-256 root DER fingerprint in local storage and blocks a changed root. First delivery is HTTPS transport trust, not independent identity proof; users are told to compare the fingerprint through a separate trusted channel. The pin is public data and persists across logout.
- Receipt verification uses the supplied trusted root/issuer, account extension, certificate usages/serials, current validity, signed CRL, participant signatures, and record hash. Historical TSA validation and independent timestamping are not implemented.
- Balances remain “Not verified” until the user unlocks local keys and receipt-chain verification and local decryption complete. Reversals currently cause balance verification to stop rather than be miscounted.
- State/navigation use small in-app React state, API access uses a credentialed same-origin fetch wrapper, and forms use native browser validation. React Router, a server-state library, React Hook Form/Zod, ESLint, and Prettier are not included.
- PWA/offline caching, QR flows, and admin surfaces are not implemented. A public local JSON receipt verifier is included; receipt files are never uploaded to an API. No API secrets are placed in a service-worker cache.
