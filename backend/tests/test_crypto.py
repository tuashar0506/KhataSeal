import copy
import uuid

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from khata.crypto import *
from khata.schemas import Envelope


def metadata():
    return dict(version=1, domain="KhataSeal.transaction", id=str(uuid.uuid4()),
                ledger_id=str(uuid.uuid4()), shopkeeper_id=str(uuid.uuid4()), customer_id=str(uuid.uuid4()),
                signing_certificates=dict(shopkeeper="1", customer="2"),
                encryption_certificates=dict(shopkeeper="3", customer="4"),
                sequence=1, previous_hash="0"*64, created_at=1700000000, expires_at=1700000900)


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def test_canonical_and_base64():
    assert canonicalize({"z": 1, "a": "é"}) == b'{"a":"\xc3\xa9","z":1}'
    for bad in ("YQ==", "YR", "+A", "a"):
        with pytest.raises(ValueError):
            b64url_decode(bad)


def test_signatures():
    key = ec.generate_private_key(ec.SECP256R1())
    signature = sign(key, b"test")
    assert len(b64url_decode(signature)) == 64
    verify_signature(key.public_key(), signature, b"test")
    with pytest.raises(InvalidSignature):
        verify_signature(key.public_key(), signature, b"changed")
    assert der_to_p1363(p1363_to_der(b64url_decode(signature))) == b64url_decode(signature)


def test_hybrid_and_strict_schema(rsa_key):
    env = encrypt_payload(metadata(), dict(version=1, kind="credit", amount_paisa=100,
                         description="test", reverses=None), dict(shopkeeper=rsa_key.public_key(), customer=rsa_key.public_key()))
    assert decrypt_payload(env, "customer", rsa_key).amount_paisa == 100
    for field, value in (("sequence", True), ("version", True), ("sequence", 9007199254740992),
                         ("nonce", "bad"), ("unknown", 1)):
        changed = env.model_dump()
        changed[field] = value
        with pytest.raises(ValueError):
            Envelope.model_validate(changed)
    changed = env.model_dump()
    changed["sequence"] = 2
    with pytest.raises(InvalidTag):
        decrypt_payload(changed, "customer", rsa_key)


@pytest.mark.parametrize("mutation", ["ciphertext", "aad", "wrapped", "commitment", "wrong_key"])
def test_decryption_failures(rsa_key, mutation):
    env = encrypt_payload(metadata(), dict(version=1, kind="credit", amount_paisa=1,
                         description="", reverses=None), dict(shopkeeper=rsa_key.public_key(), customer=rsa_key.public_key())).model_dump()
    key = rsa_key
    if mutation == "ciphertext":
        raw = b64url_decode(env["ciphertext"])
        env["ciphertext"] = b64url_encode(bytes([raw[0] ^ 1]) + raw[1:])
    elif mutation == "aad":
        env["sequence"] += 1
    elif mutation == "wrapped":
        env["wrapped_keys"]["customer"] = b64url_encode(bytes(384))
    elif mutation == "commitment":
        env["key_commitment"] = "0"*64
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    with pytest.raises((ValueError, InvalidTag)):
        decrypt_payload(env, "customer", key)


@pytest.mark.parametrize("signature", ["", "AA", b64url_encode(bytes(64))])
def test_invalid_signature(signature):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises((ValueError, InvalidSignature)):
        verify_signature(key.public_key(), signature, b"test")


def test_public_vector():
    from pathlib import Path
    from cryptography.hazmat.primitives import serialization
    vector = json.loads((Path(__file__).resolve().parents[2] / "verifier/vectors.json").read_text())
    key = serialization.load_der_public_key(b64url_decode(vector["signing_spki"]))
    assert canonicalize(vector["payload"]).decode() == vector["payload_canonical"]
    assert canonicalize(vector["envelope"]).decode() == vector["envelope_canonical"]
    assert aad(vector["envelope"]).decode() == vector["aad_canonical"]
    for signature in vector["signatures"].values():
        verify_signature(key, signature, canonicalize(vector["envelope"]))
    assert transaction_hash(vector["envelope"], vector["signatures"]) == vector["record_hash"]
