"""Interoperable cryptographic primitives; no private keys leave these helpers."""
import base64
import hashlib
import hmac
import json
import os
import re

import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def canonicalize(value) -> bytes:
    if hasattr(value, "model_dump"):
        value = value.model_dump()
    return rfc8785.dumps(value)


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("noncanonical base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise ValueError("invalid base64url") from exc
    if b64url_encode(raw) != value:
        raise ValueError("noncanonical base64url")
    return raw


def der_to_p1363(signature: bytes) -> bytes:
    r, s = utils.decode_dss_signature(signature)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p1363_to_der(signature: bytes) -> bytes:
    if len(signature) != 64:
        raise ValueError("P256 signature requires 64 bytes")
    return utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))


def require_signing_key(key):
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("P-256 key required")


def require_encryption_key(key):
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072 or key.public_numbers().e != 65537:
        raise ValueError("RSA-3072 exponent 65537 required")


def sign(private_key, data: bytes) -> str:
    require_signing_key(private_key.public_key())
    return b64url_encode(der_to_p1363(private_key.sign(data, ec.ECDSA(hashes.SHA256()))))


def verify_signature(public_key, signature: str, data: bytes) -> None:
    require_signing_key(public_key)
    public_key.verify(p1363_to_der(b64url_decode(signature)), data, ec.ECDSA(hashes.SHA256()))


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def key_commitment(key: bytes) -> str:
    if len(key) != 32:
        raise ValueError("AES-256 key required")
    return hashlib.sha256(b"KhataSeal.key.v1\0" + key).hexdigest()


def aad(envelope) -> bytes:
    value = envelope.model_dump() if hasattr(envelope, "model_dump") else dict(envelope)
    return canonicalize({k: v for k, v in value.items() if k not in {"nonce", "ciphertext", "wrapped_keys", "key_commitment"}})


def encrypt_payload(metadata: dict, payload, public_keys: dict):
    from .schemas import Envelope, Payload
    forbidden = {"nonce", "ciphertext", "wrapped_keys", "key_commitment"}
    if forbidden.intersection(metadata):
        raise ValueError("metadata contains encryption fields")
    payload = Payload.model_validate(payload)
    key, nonce = os.urandom(32), os.urandom(12)
    wrapped = {}
    for party in ("shopkeeper", "customer"):
        require_encryption_key(public_keys[party])
        wrapped[party] = b64url_encode(public_keys[party].encrypt(key, oaep()))
    value = dict(metadata, nonce=b64url_encode(nonce), wrapped_keys=wrapped,
                 key_commitment=key_commitment(key),
                 ciphertext=b64url_encode(AESGCM(key).encrypt(nonce, canonicalize(payload), aad(metadata))))
    return Envelope.model_validate(value)


def decrypt_payload(envelope, party: str, private_key):
    from .schemas import Envelope, Payload
    envelope = Envelope.model_validate(envelope)
    if party not in ("shopkeeper", "customer"):
        raise ValueError("invalid party")
    require_encryption_key(private_key.public_key())
    key = private_key.decrypt(b64url_decode(getattr(envelope.wrapped_keys, party)), oaep())
    if not hmac.compare_digest(key_commitment(key), envelope.key_commitment):
        raise ValueError("key commitment mismatch")
    plaintext = AESGCM(key).decrypt(b64url_decode(envelope.nonce), b64url_decode(envelope.ciphertext), aad(envelope))
    value = json.loads(plaintext)
    payload = Payload.model_validate(value)
    if canonicalize(payload) != plaintext:
        raise ValueError("payload is not canonical")
    return payload


def transaction_hash(envelope, signatures) -> str:
    from .schemas import Envelope, Signatures
    envelope = Envelope.model_validate(envelope).model_dump()
    signatures = Signatures.model_validate(signatures).model_dump()
    return hashlib.sha256(canonicalize(dict(domain="KhataSeal.record", version=1, envelope=envelope, signatures=signatures))).hexdigest()
