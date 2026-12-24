import pytest
from khata.crypto import b64url_encode, canonicalize, sign
from test_api import env, envelope, register, setup_ledger  # noqa: F401
from test_pki import load_verifier


def finalise(env):
    s, c, shop, customer, conn, keys = setup_ledger(env)
    e = envelope(shop, customer, conn, keys)
    body = {"envelope": e, "signature": sign(keys["shopkeeper"][0], canonicalize(e))}
    assert s.post("/api/transactions", json=body).status_code == 201
    r = c.post(f'/api/transactions/{e["id"]}/approve', json={"signature": sign(keys["customer"][0], canonicalize(e))})
    assert r.status_code == 200, r.text
    return s, c, shop, customer, conn, keys, r.json()


def test_revocation_keeps_history_but_blocks_new_signing(env):
    s, c, shop, customer, conn, keys, receipt = finalise(env)
    pki, verifier = env.state.pki, load_verifier()
    def check(value):
        return verifier.verify_receipt(value, pki.root_certificate, pki.issuing_certificate, pki.crl_pem())
    later = envelope(shop, customer, conn, keys)
    later.update(sequence=2, previous_hash=receipt["record_hash"])
    pki.revoke(later["signing_certificates"]["customer"])
    assert check(receipt) == receipt["record_hash"]
    stripped = {k: v for k, v in receipt.items() if k != "timestamp"}
    with pytest.raises(ValueError, match="revoked"):
        check(stripped)
    forged = dict(receipt, timestamp=dict(receipt["timestamp"], signature=b64url_encode(bytes(64))))
    with pytest.raises(Exception):
        check(forged)
    moved = dict(receipt, timestamp=dict(receipt["timestamp"], time=receipt["timestamp"]["time"] - 1))
    with pytest.raises(Exception):
        check(moved)
    body = {"envelope": later, "signature": sign(keys["shopkeeper"][0], canonicalize(later))}
    assert s.post("/api/transactions", json=body).status_code >= 400 or \
        c.post(f'/api/transactions/{later["id"]}/approve',
               json={"signature": sign(keys["customer"][0], canonicalize(later))}).status_code >= 400


def test_directory_is_limited_to_ledger_partners(env):
    s, c, shop, customer, conn, keys = setup_ledger(env)
    stranger, _ = register(env, "customer", "stranger")
    assert s.get(f'/api/directory/{customer["id"]}').status_code == 200
    assert c.get(f'/api/directory/{shop["id"]}').status_code == 200
    assert stranger.get(f'/api/directory/{customer["id"]}').status_code == 404
