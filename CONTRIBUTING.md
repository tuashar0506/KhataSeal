# Contributing

Read the protocol, threat model and limitations before changing cryptographic
code. Use fictional data, small reviewable changes and separate signing domains.
Never replace library cryptography with home-grown primitives.

1. Install dependencies using the committed locks.
2. Run the focused tests for your change, then the integration checks in TESTING.md.
3. Include actual commands, failures and remaining uncertainty in your PR.
4. Add mutation tests when altering signed fields or authorization.
5. Keep translations in parity; obtain fluent Nepali review before claiming quality.

Changes are licensed under Apache-2.0. Do not include secrets or private receipts.
