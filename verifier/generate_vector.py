"""Explicit fixture regeneration only: random keys are never serialized."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from khata.crypto import aad, b64url_encode, canonicalize, encrypt_payload, sign, transaction_hash


def main():
    signing = ec.generate_private_key(ec.SECP256R1())
    encryption = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    identifiers = [f"00000000-0000-4000-8000-{n:012d}" for n in range(1, 5)]
    metadata = dict(version=1, domain="KhataSeal.transaction", id=identifiers[0],
                    ledger_id=identifiers[1], shopkeeper_id=identifiers[2], customer_id=identifiers[3],
                    signing_certificates=dict(shopkeeper="1", customer="2"),
                    encryption_certificates=dict(shopkeeper="3", customer="4"),
                    sequence=1, previous_hash="0"*64, created_at=1700000000, expires_at=1700000900)
    payload = dict(version=1, kind="credit", amount_paisa=12345, description="चाय / café", reverses=None)
    envelope = encrypt_payload(metadata, payload, dict(shopkeeper=encryption.public_key(), customer=encryption.public_key()))
    signatures = {party: sign(signing, canonicalize(envelope)) for party in ("shopkeeper", "customer")}
    def spki(key):
        return b64url_encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    vector = dict(note="Public synthetic verification fixture; private keys discarded. Payload is known but not independently decryptable.",
                  signing_spki=spki(signing), encryption_spki=spki(encryption), payload=payload,
                  payload_canonical=canonicalize(payload).decode(), envelope=envelope.model_dump(),
                  envelope_canonical=canonicalize(envelope).decode(), aad_canonical=aad(envelope).decode(),
                  signatures=signatures, record_hash=transaction_hash(envelope, signatures))
    destination = Path(__file__).with_name("vectors.json")
    if destination.exists():
        raise ValueError("refusing to overwrite fixed interoperability fixture")
    destination.write_text(json.dumps(vector, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main()
