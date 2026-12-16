# Reproducible fictional use cases

Run:

```sh
uv run pytest tests/test_usecases.py -q
```

Each case creates a fresh temporary SQLite database, encrypted issuing CA,
offline root, two fictional accounts, separate key pairs, proof-of-possession
enrollment and an explicitly accepted relationship. No existing database is
reset. These are real API/cryptography demonstrations, not all-browser recordings.

## 1. Local grocery shop

**Problem:** a customer disputes a notebook credit purchase.
**Actors:** fictional grocery shopkeeper and customer (`example.test` accounts).
**Workflow:** credit NPR 1,250.50; fresh AES key, two OAEP wraps, shopkeeper
signature; both recipients decrypt; customer signs identical envelope; API
atomically finalizes; both independently verify receipt and resulting balance.
**Observed balance:** 125,050 paisa.

## 2. Wholesale business

**Problem:** partial repayments are omitted or incorrectly subtracted.
**Actors:** fictional wholesaler and retailer (retailer is customer role).
**Workflow:** credit NPR 100,000.00, then repayments NPR 25,000.00 and
NPR 15,000.00. Each entry undergoes a new encryption/dual-approval ceremony and
references the previous confirmed head. Both recipients independently decrypt
and validate every entry and ledger hash.
**Observed balances:** 10,000,000 → 7,500,000 → 6,000,000 paisa.

## 3. Electronics repair shop

**Problem:** original agreed charge, advance and final settlement are disputed.
**Actors:** fictional repair shopkeeper and device owner.
**Workflow:** agreed credit NPR 5,000.00, recorded advance NPR 1,000.00,
remaining settlement NPR 4,000.00. Each record has separate mutual signatures
and a portable receipt. No old financial record is edited.
**Observed balances:** 500,000 → 400,000 → 0 paisa.

## Evidence and limitations

`docs/evidence/usecases.xml` contains genuine pytest observations: **3 passed**.
The integrated backend report also includes these cases. Tests assert independent
decryption, receipt verification, exact integer balances, sequence count and head
hash. The examples do not establish legal identity, goods delivery, repair
quality or physical cash transfer. No real customer or payment account is used.
