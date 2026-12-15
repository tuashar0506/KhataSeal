import time
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

from khata.app import create_app
from khata.database import Base, Session
from khata.pki import PKI, initialize_pki
from khata.crypto import b64url_encode, b64url_decode, sign, canonicalize, encrypt_payload, oaep


@pytest.fixture
def env(tmp_path):
    password = b"test-password-long-enough"
    initialize_pki(tmp_path / "pki", tmp_path / "offline.pem", password)
    app = create_app(f"sqlite:///{tmp_path}/test.db", PKI(tmp_path / "pki", password), False)
    Base.metadata.create_all(app.state.engine)
    return app


def register(app, role, n):
    c = TestClient(app)
    r = c.post("/api/auth/register", json={"email": f"{n}@example.test", "password": "long-test-password", "display_name": n, "role": role})
    assert r.status_code == 201, r.text
    c.headers["X-CSRF-Token"] = c.cookies["khata_csrf"]
    return c, r.json()


def enroll(c, account):
    signing = ec.generate_private_key(ec.SECP256R1())
    encryption = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    def spki(key):
        return b64url_encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    sk, ek = spki(signing), spki(encryption)
    ch = c.post("/api/enrollment/challenge").json()
    wrapped = c.post("/api/enrollment/encryption-challenge", json={"challenge_id": ch["id"], "encryption_spki": ek})
    assert wrapped.status_code == 200, wrapped.text
    transcript = {"domain": "KhataSeal.enrollment", "version": 1, "challenge": ch["challenge"], "account_id": account["id"], "signing_spki": sk, "encryption_spki": ek}
    body = {"challenge_id": ch["id"], "signing_spki": sk, "encryption_spki": ek, "proof": sign(signing, canonicalize(transcript)), "encryption_proof": b64url_encode(encryption.decrypt(b64url_decode(wrapped.json()["wrapped_challenge"]), oaep())), "device_name": "test browser"}
    assert c.post("/api/enrollment", json=dict(body, encryption_proof=b64url_encode(b"wrong"))).status_code == 400
    assert c.post("/api/enrollment", json=dict(body, proof=b64url_encode(bytes(64)))).status_code == 400
    r = c.post("/api/enrollment", json=body)
    assert r.status_code == 200, r.text
    assert c.post("/api/enrollment", json=body).status_code == 400
    return signing, encryption, r.json()


def setup_ledger(app):
    s, shopkeeper = register(app, "shopkeeper", "shop")
    c, customer = register(app, "customer", "customer")
    shop = s.post("/api/shops", json={"name": "My shop"}).json()
    conn = s.post("/api/connections", json={"shop_id": shop["id"], "customer_email": customer["email"]}).json()
    assert s.post(f'/api/connections/{conn["id"]}/accept').status_code == 404
    assert c.post(f'/api/connections/{conn["id"]}/accept').status_code == 200
    keys = {"shopkeeper": enroll(s, shopkeeper), "customer": enroll(c, customer)}
    return s, c, shopkeeper, customer, conn, keys


def envelope(shopkeeper, customer, conn, keys):
    def serial(role, kind):
        return str(x509.load_pem_x509_certificate(keys[role][2][kind + "_certificate"].encode()).serial_number)
    now = int(time.time())
    meta = {"version": 1, "domain": "KhataSeal.transaction", "id": str(uuid.uuid4()), "ledger_id": conn["id"], "shopkeeper_id": shopkeeper["id"], "customer_id": customer["id"], "signing_certificates": {r: serial(r, "signing") for r in keys}, "encryption_certificates": {r: serial(r, "encryption") for r in keys}, "sequence": 1, "previous_hash": "0" * 64, "created_at": now, "expires_at": now + 600}
    return encrypt_payload(meta, {"version": 1, "kind": "credit", "amount_paisa": 123456789, "description": "private purchase", "reverses": None}, {r: keys[r][1].public_key() for r in keys}).model_dump(mode="json")


def test_auth_csrf_expiry_revocation(env):
    c, account = register(env, "customer", "alice")
    assert c.get("/api/auth/me").json()["id"] == account["id"]
    csrf = c.headers.pop("X-CSRF-Token")
    assert c.post("/api/auth/logout").status_code == 403
    c.headers["X-CSRF-Token"] = csrf
    c.headers["Origin"] = "https://evil.test"
    assert c.post("/api/auth/logout").status_code == 403
    del c.headers["Origin"]
    with env.state.session_factory() as db:
        session = db.query(Session).first()
        session.expires_at = 0
        db.commit()
    assert c.get("/api/auth/me").status_code == 401
    assert c.post("/api/auth/login", json={"email": account["email"], "password": "wrong"}).status_code == 401
    assert c.post("/api/auth/login", json={"email": account["email"], "password": "long-test-password"}).status_code == 200
    c.headers["X-CSRF-Token"] = c.cookies["khata_csrf"]
    sid = c.get("/api/auth/sessions").json()[-1]["id"]
    assert c.delete(f"/api/auth/sessions/{sid}").status_code == 200
    assert c.get("/api/auth/me").status_code == 401
    assert TestClient(env).post("/api/auth/register", json={"email": "x@e.test", "password": "short", "display_name": "x", "role": "customer"}).status_code == 422


def test_encrypted_approval_and_authorization(env):
    s, c, shopkeeper, customer, conn, keys = setup_ledger(env)
    e = envelope(shopkeeper, customer, conn, keys)
    sig = sign(keys["shopkeeper"][0], canonicalize(e))
    r = s.post("/api/transactions", json={"envelope": e, "signature": sig})
    assert r.status_code == 201, r.text
    assert s.post("/api/transactions", json={"envelope": e, "signature": sig}).status_code == 201
    outsider, _ = register(env, "customer", "outsider")
    assert outsider.get(f'/api/transactions/{e["id"]}').status_code == 404
    assert outsider.get(f'/api/ledgers/{conn["id"]}').status_code == 404
    signature = sign(keys["customer"][0], canonicalize(e))
    assert s.post(f'/api/transactions/{e["id"]}/approve', json={"signature": signature}).status_code == 403
    assert c.post(f'/api/transactions/{e["id"]}/approve', json={"signature": sig}).status_code == 400
    approved = c.post(f'/api/transactions/{e["id"]}/approve', json={"signature": signature})
    assert approved.status_code == 200, approved.text
    assert c.post(f'/api/transactions/{e["id"]}/approve', json={"signature": signature}).json() == approved.json()
    assert c.get(f'/api/ledgers/{conn["id"]}').json()["sequence"] == 1
    assert s.post(f'/api/transactions/{e["id"]}/cancel').status_code == 409
    assert s.get(f'/api/transactions/{e["id"]}/receipt').json() == approved.json()
    with env.state.engine.connect() as db:
        rows = db.exec_driver_sql("SELECT envelope, receipt FROM transactions").all()
    assert "private purchase" not in str(rows) and "123456789" not in str(rows)
    assert "issuing_certificate" in approved.json()


def test_tamper_revocation_stale_and_strict(env):
    s, c, shopkeeper, customer, conn, keys = setup_ledger(env)
    e = envelope(shopkeeper, customer, conn, keys)
    sig = sign(keys["shopkeeper"][0], canonicalize(e))
    bad = dict(e, plaintext_amount=5)
    assert s.post("/api/transactions", json={"envelope": bad, "signature": sig}).status_code == 422
    bad = dict(e, previous_hash="1" * 64)
    assert s.post("/api/transactions", json={"envelope": bad, "signature": sign(keys["shopkeeper"][0], canonicalize(bad))}).status_code == 409
    assert s.post("/api/transactions", json={"envelope": e, "signature": sig}).status_code == 201
    serial = e["signing_certificates"]["customer"]
    ch = c.post("/api/enrollment/challenge").json()
    transcript = {"domain": "KhataSeal.revoke", "version": 1, "challenge": ch["challenge"], "account_id": customer["id"], "serial": serial}
    proof = sign(keys["customer"][0], canonicalize(transcript))
    assert c.post(f"/api/certificates/{serial}/revoke", json={"challenge_id": ch["id"], "proof": proof}).status_code == 200
    assert c.post(f'/api/transactions/{e["id"]}/approve', json={"signature": sign(keys["customer"][0], canonicalize(e))}).status_code == 400
    assert c.get(f'/api/directory/{customer["id"]}').status_code == 404
    assert s.post(f'/api/transactions/{e["id"]}/cancel').status_code == 200
    assert c.post("/api/shops", content="x" * 65537).status_code == 413


def test_competing_approvals_consume_one_head(env):
    from concurrent.futures import ThreadPoolExecutor
    s, c, shopkeeper, customer, conn, keys = setup_ledger(env)
    requests = []
    for _ in range(2):
        e = envelope(shopkeeper, customer, conn, keys)
        result = s.post("/api/transactions", json={"envelope": e, "signature": sign(keys["shopkeeper"][0], canonicalize(e))})
        assert result.status_code == 201, result.text
        requests.append((e["id"], sign(keys["customer"][0], canonicalize(e))))
    def approve(item):
        client = TestClient(env)
        client.cookies.update(c.cookies)
        client.headers["X-CSRF-Token"] = c.cookies["khata_csrf"]
        return client.post(f"/api/transactions/{item[0]}/approve", json={"signature": item[1]})
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(approve, requests))
    assert sorted(r.status_code for r in results) == [200, 409], [r.text for r in results]
    ledger = c.get(f'/api/ledgers/{conn["id"]}').json()
    assert ledger["sequence"] == 1 and len(ledger["records"]) == 1
    with env.state.engine.connect() as db:
        assert db.exec_driver_sql("SELECT count(*) FROM transactions WHERE final_sequence = 1").scalar() == 1


def test_configured_origin_and_security_view(env, monkeypatch):
    monkeypatch.setenv("KHATA_ORIGIN", "https://localhost")
    c = TestClient(env)
    body = {"email": "origin@example.test", "password": "long-test-password", "display_name": "Origin", "role": "customer"}
    for origin in ("https://evil.test", "http://localhost:5173"):
        assert c.post("/api/auth/register", json=body, headers={"Origin": origin}).status_code == 403
        assert c.post("/api/auth/login", json={"email": body["email"], "password": body["password"]}, headers={"Origin": origin}).status_code == 403
    response = c.post("/api/auth/register", json=body, headers={"Origin": "https://localhost"})
    assert response.status_code == 201
    c.headers["Origin"] = "https://localhost"
    c.headers["X-CSRF-Token"] = c.cookies["khata_csrf"]
    signing, _, certificates = enroll(c, response.json())
    view = c.get("/api/security").json()
    assert len(view["devices"]) == 1 and len(view["certificates"]) == 2
    assert len(view["sessions"]) == 1
    assert {e["kind"] for e in view["events"]} >= {"session.created", "device.enrolled"}
    assert c.post("/api/auth/logout").status_code == 200


def test_enrollment_bad_proof_and_reject_expiry(env):
    s, c, shopkeeper, customer, conn, keys = setup_ledger(env)
    fresh, account = register(env, "customer", "fresh")
    ch = fresh.post("/api/enrollment/challenge").json()
    assert fresh.post("/api/enrollment/encryption-challenge", json={"challenge_id": ch["id"], "encryption_spki": "bad"}).status_code == 400
    assert s.post("/api/enrollment/encryption-challenge", json={"challenge_id": ch["id"], "encryption_spki": "bad"}).status_code == 400
    e = envelope(shopkeeper, customer, conn, keys)
    e["created_at"] = int(time.time()) - 300
    e["expires_at"] = int(time.time()) - 1
    assert s.post("/api/transactions", json={"envelope": e, "signature": sign(keys["shopkeeper"][0], canonicalize(e))}).status_code == 409
    e = envelope(shopkeeper, customer, conn, keys)
    assert s.post("/api/transactions", json={"envelope": e, "signature": sign(keys["shopkeeper"][0], canonicalize(e))}).status_code == 201
    assert s.post(f'/api/transactions/{e["id"]}/reject').status_code == 403
    assert c.post(f'/api/transactions/{e["id"]}/reject').status_code == 200
    assert c.get(f'/api/transactions/{e["id"]}/receipt').status_code == 409
    assert c.get(f'/api/ledgers/{conn["id"]}').json()["sequence"] == 0
    # Anonymous requests are bounded without relying on a proxy.
    client = TestClient(env)
    statuses = [client.post("/api/auth/login", json={"email": "absent", "password": "wrong"}).status_code for _ in range(31)]
    assert 429 in statuses
