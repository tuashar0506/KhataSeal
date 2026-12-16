# Secret-scan review

The scanner's initial 28 findings were individually inspected before publication:

| Location | Reason |
|---|---|
| `.env.example` | Placeholder `REPLACE_ME` in example DSN, not a credential |
| `backend/tests/test_api.py` | Deliberately invalid/fictional test password literals |
| `frontend/src/crypto.test.ts` | Wrong-password negative test literal |
| `frontend/src/i18n.ts` | User-facing password/passphrase labels |
| `frontend/src/ui.tsx` | Public root-pin key name/message, not a private key |
| `tests/browser_workflow.py` | Fictional local demonstration account/vault passphrases only |
| `verifier/vectors.json`, `frontend/src/test-vectors.json` | Public SPKIs, signatures, ciphertext and digests; generator never exports private/AES keys |
| `tests/test_secret_check.py` | Three later findings are symbolic fake detector hashes used to prove unknown findings fail closed |

`.secrets.baseline` contains detector hashes (not secret values), `is_secret:false`
and a review reason for these 31 exact findings. New findings fail CI even in the
same file; the checker does not suppress a whole directory or detector class.
Changing a reviewed value requires another review.

Runtime `.env`, CA private keys, databases and encrypted recovery files remain
ignored, and are not made safe to publish merely because a scanner is present.
Scan the relevant Git history as well as the settled tracked source.
