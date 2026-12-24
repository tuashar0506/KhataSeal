import importlib.util
from pathlib import Path
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from khata.pki import *
from khata.crypto import canonicalize, sign, encrypt_payload, transaction_hash
from test_crypto import metadata


def load_verifier():
    path = Path(__file__).resolve().parents[2] / "verifier" / "verify_receipt.py"
    spec = importlib.util.spec_from_file_location("receipt_verifier", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pki_and_receipt(tmp_path):
    password = b"coursework-password"
    state = tmp_path / "runtime"
    initialize_pki(state, tmp_path / "offline-root.pem", password)
    assert not (state / "root-key.pem").exists()
    assert b"ENCRYPTED PRIVATE KEY" in (state / "issuing-key.pem").read_bytes()
    pki = PKI(state, password)
    key = ec.generate_private_key(ec.SECP256R1())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    spki = lambda k: k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    meta = metadata()
    pairs = {party: pki.issue_pair(meta[party+"_id"], spki(key), spki(rsa_key)) for party in ("shopkeeper", "customer")}
    for party, pair in pairs.items():
        for purpose in ("signing", "encryption"):
            cert = validate_certificate(pair[purpose], pki.root_certificate, pki.issuing_certificate,
                                        pki.crl_pem(), purpose=purpose, account_id=meta[party+"_id"])
            meta[purpose+"_certificates"][party] = str(cert.serial_number)
    env = encrypt_payload(meta, dict(version=1, kind="credit", amount_paisa=10, description="", reverses=None),
                          dict(shopkeeper=rsa_key.public_key(), customer=rsa_key.public_key()))
    sigs = {party: sign(key, canonicalize(env)) for party in pairs}
    receipt = dict(version=1, envelope=env.model_dump(), signatures=sigs, record_hash=transaction_hash(env, sigs),
                   certificates={p: pairs[p]["signing"] for p in pairs},
                   encryption_certificates={p: pairs[p]["encryption"] for p in pairs})
    path = Path(__file__).resolve().parents[2] / "verifier" / "verify_receipt.py"
    spec = importlib.util.spec_from_file_location("receipt_verifier", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.verify_receipt(receipt, pki.root_certificate, pki.issuing_certificate, pki.crl_pem()) == receipt["record_hash"]
    checkpoint = dict(version=1, domain="KhataSeal.checkpoint", ledger_id=env.ledger_id,
                      sequence=1, head_hash=receipt["record_hash"], account_id=env.customer_id,
                      signing_certificate=env.signing_certificates.customer, created_at=1700000900)
    checkpoint_bundle = dict(statement=checkpoint, signature=sign(key, canonicalize(checkpoint)),
                             certificate=pairs["customer"]["signing"])
    assert module.verify_ledger([receipt], pki.root_certificate, pki.issuing_certificate, pki.crl_pem(),
                                expected_head=receipt["record_hash"], checkpoint=checkpoint_bundle) == receipt["record_hash"]
    for records, expected, checkpoint_arg in (
        ([receipt, receipt], None, None), ([], receipt["record_hash"], None),
        ([receipt], "0"*64, None),
        ([receipt], None, dict(checkpoint_bundle, signature="")),
    ):
        with pytest.raises(ValueError):
            module.verify_ledger(records, pki.root_certificate, pki.issuing_certificate, pki.crl_pem(),
                                 expected_head=expected, checkpoint=checkpoint_arg)
    initialize_pki(tmp_path / "other", tmp_path / "other-root-key.pem", password)
    other = PKI(tmp_path / "other", password)
    with pytest.raises(Exception):
        module.verify_receipt(receipt, other.root_certificate, pki.issuing_certificate, pki.crl_pem())
    receipt["root_certificate"] = "substituted"
    with pytest.raises(ValueError, match="substituted"):
        module.verify_receipt(receipt, pki.root_certificate, pki.issuing_certificate, pki.crl_pem())
    del receipt["root_certificate"]
    pki.revoke(meta["signing_certificates"]["customer"])
    with pytest.raises(ValueError, match="revoked"):
        module.verify_receipt(receipt, pki.root_certificate, pki.issuing_certificate, pki.crl_pem())
    with pytest.raises(ValueError):
        validate_certificate(pairs["customer"]["encryption"], pki.root_certificate, pki.issuing_certificate,
                             pki.crl_pem(), purpose="signing")
    with pytest.raises(ValueError, match="validity"):
        validate_certificate(pairs["customer"]["signing"], pki.root_certificate, pki.issuing_certificate,
                             pki.crl_pem(), purpose="signing", at=now()+timedelta(days=400))


def _parallel_revoke(state, password, serial):
    PKI(state, password).revoke(serial)


def test_cross_process_revoke_and_renew(tmp_path):
    import multiprocessing
    state, password = tmp_path / "runtime", b"coursework-password"
    initialize_pki(state, tmp_path / "offline.pem", password)
    context = multiprocessing.get_context("spawn")
    workers = [context.Process(target=_parallel_revoke, args=(state, password, serial)) for serial in ("123", "456")]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=20)
        assert worker.exitcode == 0
    pki = PKI(state, password)
    pki.renew_crl()
    crl = x509.load_pem_x509_crl(pki.crl_pem().encode())
    assert {entry.serial_number for entry in crl} == {123, 456}


@pytest.mark.parametrize("failure", ["account", "usage", "expiry", "revoked", "untrusted", "critical_crl", "stale_crl"])
def test_certificate_failures(tmp_path, failure):
    state, password = tmp_path / "runtime", b"coursework-password"
    initialize_pki(state, tmp_path / "offline.pem", password)
    pki = PKI(state, password)
    account = str(uuid.uuid4())
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, account)])
    leaf = certificate(name, pki.issuer, key.public_key(), pki.key, account=account, signing=True)
    kwargs = dict(purpose="signing", account_id=account)
    root = pki.root_certificate
    if failure == "account":
        kwargs["account_id"] = str(uuid.uuid4())
    elif failure == "usage":
        kwargs["purpose"] = "encryption"
    elif failure == "expiry":
        kwargs["at"] = now() + timedelta(days=400)
    elif failure == "revoked":
        pki.revoke(str(leaf.serial_number))
    elif failure == "untrusted":
        initialize_pki(tmp_path / "other", tmp_path / "other.pem", password)
        root = PKI(tmp_path / "other", password).root_certificate
    crl = pki.crl_pem()
    if failure in ("critical_crl", "stale_crl"):
        builder = x509.CertificateRevocationListBuilder().issuer_name(pki.issuer.subject).last_update(now()-timedelta(days=2))
        builder = builder.next_update(now()-timedelta(days=1) if failure == "stale_crl" else now()+timedelta(days=1))
        if failure == "critical_crl":
            builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.5"), b"x"), critical=True)
        crl = builder.sign(pki.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
    with pytest.raises(Exception):
        validate_certificate(pem(leaf), root, pki.issuing_certificate, crl, **kwargs)
