"""Same-origin API. Financial payloads remain encrypted throughout."""
import hashlib
import json
import os
import secrets
import time
from collections import defaultdict, deque
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import FastAPI, HTTPException, Request, Response, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, delete, update, or_
from sqlalchemy.exc import IntegrityError

from .database import Account, Session, Shop, Connection, ConnectionInvitation, Transaction, Certificate, Challenge, SecurityEvent, database


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Register(Strict):
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(min_length=1, max_length=100)
    role: Literal["shopkeeper", "customer"]


class Login(Strict):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class Profile(Strict):
    display_name: str = Field(min_length=1, max_length=100)

    @field_validator("display_name", mode="before")
    @classmethod
    def trim_name(cls, value):
        return value.strip() if isinstance(value, str) else value


class InvitationToken(Strict):
    token: str = Field(min_length=1, max_length=256)


class Name(Strict):
    name: str = Field(min_length=1, max_length=100)


class Connect(Strict):
    shop_id: str
    customer_email: str = Field(max_length=254)


class Signature(Strict):
    signature: str = Field(max_length=128)


class Enrollment(Strict):
    challenge_id: str
    signing_spki: str = Field(max_length=4096)
    encryption_spki: str = Field(max_length=4096)
    proof: str = Field(max_length=128)
    encryption_proof: str = Field(max_length=128)
    device_name: str = Field(min_length=1, max_length=100)


class EncryptionChallenge(Strict):
    challenge_id: str
    encryption_spki: str = Field(max_length=4096)


class Revoke(Strict):
    challenge_id: str
    proof: str = Field(max_length=128)


def create_app(database_url=None, pki=None, secure_cookies=None):
    from . import crypto
    from .schemas import Envelope
    engine, factory = database(database_url or os.getenv("DATABASE_URL", "sqlite:///khataseal.db"))
    app = FastAPI(title="KhataSeal", docs_url=None, redoc_url=None)
    app.state.engine, app.state.session_factory = engine, factory
    app.state.pki = pki
    secure = secure_cookies if secure_cookies is not None else os.getenv("KHATA_SECURE_COOKIES", "true").lower() != "false"
    hasher = PasswordHasher()
    dummy = hasher.hash(secrets.token_urlsafe(32))
    rates: dict[tuple[str, bool], deque[float]] = defaultdict(deque)

    def ca():
        if app.state.pki is None:
            from .pki import PKI
            app.state.pki = PKI(os.environ["KHATA_STATE_DIR"], os.environ["KHATA_CA_PASSWORD"].encode())
        return app.state.pki

    @app.middleware("http")
    async def boundaries(request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            expected_origin = os.getenv("KHATA_ORIGIN", str(request.base_url).rstrip("/"))
            if origin and origin != expected_origin:
                return Response('{"detail":"cross-origin request"}', 403, media_type="application/json")
        # Bound actual streamed bytes, not merely attacker-controlled Content-Length.
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 65536:
                return Response('{"detail":"request too large"}', 413, media_type="application/json")
        request._body = bytes(body)
        now = time.monotonic()
        key = (request.client.host if request.client else "unknown", request.url.path.startswith("/api/auth/"))
        if len(rates) > 10000:
            return Response('{"detail":"rate limiter capacity"}', 503, media_type="application/json")
        bucket = rates[key]
        while bucket and bucket[0] < now - 60:
            bucket.popleft()
        if len(bucket) >= (30 if key[1] else 300):
            return Response('{"detail":"rate limit"}', 429, media_type="application/json")
        bucket.append(now)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def db():
        # Every consumer uses function scope: commit/rollback must finish before
        # ASGI response-start, including on real sockets with immediate follow-ups.
        with factory() as session:
            try:
                yield session
                session.commit()
            except IntegrityError:
                session.rollback()
                raise HTTPException(409, "conflict")

    def current(request: Request, session=Depends(db, scope="function")):
        token = request.cookies.get("khata_session", "")
        auth = session.get(Session, hashlib.sha256(token.encode()).hexdigest())
        if not auth or auth.expires_at <= int(time.time()):
            raise HTTPException(401, "authentication required")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            supplied = request.headers.get("x-csrf-token", "")
            if not supplied or not secrets.compare_digest(supplied, auth.csrf) or request.cookies.get("khata_csrf") != supplied:
                raise HTTPException(403, "CSRF token required")
        request.state.auth = auth
        return session.get(Account, auth.account_id)

    def user(a):
        return {k: getattr(a, k) for k in ("id", "email", "display_name", "role")}

    def audit(session, account_id, kind):
        session.add(SecurityEvent(account_id=account_id, kind=kind, created_at=int(time.time())))

    def login_session(a, response, session):
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        session.add(Session(id=hashlib.sha256(token.encode()).hexdigest(), account_id=a.id, csrf=csrf, expires_at=int(time.time()) + 28800))
        audit(session, a.id, "session.created")
        response.set_cookie("khata_session", token, httponly=True, secure=secure, samesite="strict", max_age=28800, path="/")
        response.set_cookie("khata_csrf", csrf, secure=secure, samesite="strict", max_age=28800, path="/")
        return user(a)

    @app.get("/api/health")
    def health():
        with engine.connect() as c:
            c.exec_driver_sql("SELECT 1")
        return {"status": "ok"}

    @app.post("/api/auth/register", status_code=201)
    def register(body: Register, response: Response, session=Depends(db, scope="function")):
        a = Account(email=body.email.lower(), display_name=body.display_name, role=body.role, password=hasher.hash(body.password))
        session.add(a)
        session.flush()
        return login_session(a, response, session)

    @app.post("/api/auth/login")
    def login(body: Login, response: Response, session=Depends(db, scope="function")):
        a = session.scalar(select(Account).where(Account.email == body.email.lower()))
        try:
            hasher.verify(a.password if a else dummy, body.password)
        except VerificationError:
            raise HTTPException(401, "invalid credentials")
        if a is None:
            raise HTTPException(401, "invalid credentials")
        return login_session(a, response, session)

    @app.get("/api/auth/me")
    def me(a=Depends(current, scope="function")):
        return user(a)

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        session.delete(request.state.auth)
        audit(session, a.id, "session.logout")
        response.delete_cookie("khata_session", path="/")
        response.delete_cookie("khata_csrf", path="/")
        return {"status": "logged out"}

    @app.patch("/api/auth/me")
    def edit_me(body: Profile, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        a.display_name = body.display_name
        session.flush()
        return user(a)

    @app.get("/api/auth/sessions")
    def sessions(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        return [{"id": s.id, "expires_at": s.expires_at} for s in session.scalars(select(Session).where(Session.account_id == a.id))]

    @app.delete("/api/auth/sessions/{sid}")
    def revoke_session(sid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        session.execute(delete(Session).where(Session.id == sid, Session.account_id == a.id))
        audit(session, a.id, "session.revoked")
        return {"status": "revoked"}

    @app.post("/api/shops", status_code=201)
    def shop(body: Name, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        if a.role != "shopkeeper":
            raise HTTPException(403, "shopkeeper required")
        s = Shop(owner_id=a.id, name=body.name)
        session.add(s)
        session.flush()
        return {"id": s.id, "owner_id": s.owner_id, "name": s.name}

    @app.get("/api/shops")
    def shops(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        connected = select(Connection.shop_id).where(Connection.customer_id == a.id, Connection.state == "accepted")
        return [{"id": s.id, "owner_id": s.owner_id, "name": s.name} for s in session.scalars(select(Shop).where(or_(Shop.owner_id == a.id, Shop.id.in_(connected))))]

    def connection_view(c):
        return {k: getattr(c, k) for k in ("id", "shop_id", "shopkeeper_id", "customer_id", "state", "sequence", "head_hash")} | {"ledger_id": c.id}

    @app.post("/api/connections", status_code=201)
    def connect(body: Connect, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        if a.role != "shopkeeper":
            raise HTTPException(403, "shopkeeper required")
        s = session.get(Shop, body.shop_id)
        customer = session.scalar(select(Account).where(Account.email == body.customer_email.lower(), Account.role == "customer"))
        if not s or s.owner_id != a.id:
            raise HTTPException(404, "shop not found")
        if not customer:
            raise HTTPException(404, "customer not found")
        # Serialize pair creation with invitation redemption on both supported DBs.
        session.execute(update(Shop).where(Shop.id == s.id).values(name=Shop.name))
        existing = session.scalar(select(Connection).where(Connection.shop_id == s.id, Connection.customer_id == customer.id))
        if existing:
            raise HTTPException(409, f"connection already {existing.state}")
        c = Connection(shop_id=s.id, shopkeeper_id=a.id, customer_id=customer.id)
        session.add(c)
        session.flush()
        return connection_view(c)

    @app.post("/api/shops/{shop_id}/invitations", status_code=201)
    def invite(shop_id: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        if a.role != "shopkeeper":
            raise HTTPException(403, "shopkeeper required")
        s = session.get(Shop, shop_id)
        if not s or s.owner_id != a.id:
            raise HTTPException(404, "shop not found")
        token = secrets.token_urlsafe(32)
        invitation = ConnectionInvitation(shop_id=s.id, created_by=a.id,
            token_hash=hashlib.sha256(token.encode()).hexdigest(), expires_at=int(time.time()) + 86400)
        session.add(invitation)
        session.flush()
        return {"token": token, "expires_at": invitation.expires_at,
                "shop": {"id": s.id, "name": s.name}, "owner": {"display_name": a.display_name}}

    def find_invitation(body, a, session):
        if a.role != "customer":
            raise HTTPException(403, "customer required")
        invitation = session.scalar(select(ConnectionInvitation).where(
            ConnectionInvitation.token_hash == hashlib.sha256(body.token.encode()).hexdigest()).execution_options(populate_existing=True))
        if not invitation:
            raise HTTPException(404, "invitation not found")
        if invitation.used_by and invitation.used_by != a.id:
            raise HTTPException(409, "invitation unavailable")
        if not invitation.used_by and invitation.expires_at <= int(time.time()):
            raise HTTPException(410, "invitation expired")
        return invitation

    def pair(invitation, a, session):
        return session.scalar(select(Connection).where(Connection.shop_id == invitation.shop_id,
            Connection.customer_id == a.id).execution_options(populate_existing=True))

    @app.post("/api/connection-invitations/preview")
    def preview_invitation(body: InvitationToken, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        invitation = find_invitation(body, a, session)
        s = session.get(Shop, invitation.shop_id)
        owner = session.get(Account, s.owner_id)
        c = pair(invitation, a, session)
        result = {"shop": {"id": s.id, "name": s.name}, "owner": {"display_name": owner.display_name},
                  "expires_at": invitation.expires_at, "status": "already_connected" if c and c.state == "accepted" else "available"}
        if c and c.state == "accepted":
            result["connection_id"] = c.id
        return result

    @app.post("/api/connection-invitations/accept")
    def accept_invitation(body: InvitationToken, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        invitation = find_invitation(body, a, session)
        if invitation.used_by == a.id:
            return connection_view(pair(invitation, a, session))
        now = int(time.time())
        consumed = session.execute(update(ConnectionInvitation).where(
            ConnectionInvitation.id == invitation.id, ConnectionInvitation.used_by.is_(None),
            ConnectionInvitation.expires_at > now).values(used_by=a.id, used_at=now))
        if consumed.rowcount != 1:
            invitation = find_invitation(body, a, session)
            if invitation.used_by == a.id:
                return connection_view(pair(invitation, a, session))
            raise HTTPException(409, "invitation unavailable")
        session.execute(update(Shop).where(Shop.id == invitation.shop_id).values(name=Shop.name))
        c = pair(invitation, a, session)
        if not c:
            s = session.get(Shop, invitation.shop_id)
            c = Connection(shop_id=s.id, shopkeeper_id=s.owner_id, customer_id=a.id, state="accepted")
            session.add(c)
        else:
            c.state = "accepted"
        session.flush()
        invitation.connection_id = c.id
        session.flush()
        return connection_view(c)

    def visible(a):
        return or_(Connection.shopkeeper_id == a.id, Connection.customer_id == a.id)

    @app.get("/api/connections")
    def connections(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        return [connection_view(c) for c in session.scalars(select(Connection).where(visible(a)))]

    @app.post("/api/connections/{cid}/accept")
    def accept(cid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        c = session.get(Connection, cid)
        if not c or c.customer_id != a.id:
            raise HTTPException(404, "connection not found")
        c.state = "accepted"
        return connection_view(c)

    @app.get("/api/ledgers")
    def ledgers(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        return [connection_view(c) for c in session.scalars(select(Connection).where(visible(a), Connection.state == "accepted"))]

    def get_ledger(lid, a, session):
        c = session.get(Connection, lid)
        if not c or a.id not in (c.shopkeeper_id, c.customer_id) or c.state != "accepted":
            raise HTTPException(404, "ledger not found")
        return c

    def tx_view(t):
        return {"id": t.id, "envelope": json.loads(t.envelope), "shopkeeper_signature": t.shopkeeper_signature, "state": t.state}

    def get_tx(tid, a, session):
        t = session.get(Transaction, tid)
        if not t:
            raise HTTPException(404, "transaction not found")
        c = get_ledger(t.ledger_id, a, session)
        return t, c

    @app.get("/api/ledgers/{lid}")
    def ledger(lid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        c = get_ledger(lid, a, session)
        ts = list(session.scalars(select(Transaction).where(Transaction.ledger_id == lid)))
        records = [json.loads(t.receipt) for t in ts if t.receipt]
        records.sort(key=lambda r: r["envelope"]["sequence"])
        return {"ledger_id": lid, "sequence": c.sequence, "head_hash": c.head_hash, "records": records, "pending": [tx_view(t) for t in ts if t.state == "pending"]}

    def trusted(serial, aid, purpose, session):
        cert = session.get(Certificate, serial)
        if not cert or cert.account_id != aid or cert.purpose != purpose or cert.revoked:
            raise HTTPException(400, "inactive or mismatched certificate")
        # Issuer/chain, validity, identity and usage verification supplied by PKI adapter.
        from .pki import validate_certificate
        try:
            validate_certificate(cert.pem, ca().root_certificate, ca().issuing_certificate, ca().crl_pem(), account_id=aid, purpose=purpose, serial=serial)
        except ValueError:
            raise HTTPException(400, "untrusted certificate")
        return cert

    def check_envelope(e, c, session):
        # Serialize certificate revocation against finalization. Stable ordering
        # avoids PostgreSQL deadlocks; SQLite obtains its writer lock here.
        serials = sorted(e[k][r] for k in ("signing_certificates", "encryption_certificates") for r in ("shopkeeper", "customer"))
        for serial in serials:
            session.execute(update(Certificate).where(Certificate.serial == serial).values(revoked=Certificate.revoked))
        now = int(time.time())
        if e["shopkeeper_id"] != c.shopkeeper_id or e["customer_id"] != c.customer_id:
            raise HTTPException(400, "ledger identity mismatch")
        if e["created_at"] > now + 60 or e["expires_at"] <= now or e["expires_at"] - e["created_at"] > 900:
            raise HTTPException(409, "expired or invalid transaction lifetime")
        certs = {}
        for role in ("shopkeeper", "customer"):
            aid = getattr(c, role + "_id")
            for kind in ("signing", "encryption"):
                certs[kind, role] = trusted(e[kind + "_certificates"][role], aid, kind, session)
        return certs

    def verify(cert, sig, data):
        try:
            crypto.verify_signature(x509.load_pem_x509_certificate(cert.pem.encode()).public_key(), sig, data)
        except Exception:
            raise HTTPException(400, "invalid signature")

    @app.post("/api/transactions", status_code=201)
    def submit(body: dict, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        if set(body) != {"envelope", "signature"} or not isinstance(body["signature"], str):
            raise HTTPException(422, "invalid transaction request")
        try:
            e = Envelope.model_validate(body["envelope"]).model_dump(mode="json")
        except ValueError as ex:
            raise HTTPException(422, "invalid envelope") from ex
        c = get_ledger(e["ledger_id"], a, session)
        if a.id != c.shopkeeper_id:
            raise HTTPException(403, "shopkeeper required")
        certs = check_envelope(e, c, session)
        verify(certs["signing", "shopkeeper"], body["signature"], crypto.canonicalize(e))
        existing = session.get(Transaction, e["id"])
        if existing:
            if existing.envelope == json.dumps(e, sort_keys=True) and existing.shopkeeper_signature == body["signature"]:
                return tx_view(existing)
            raise HTTPException(409, "transaction id reused")
        if e["sequence"] != c.sequence + 1 or e["previous_hash"] != c.head_hash:
            raise HTTPException(409, "stale ledger head")
        t = Transaction(id=e["id"], ledger_id=c.id, envelope=json.dumps(e, sort_keys=True), shopkeeper_signature=body["signature"])
        session.add(t)
        session.flush()
        return tx_view(t)

    @app.get("/api/transactions")
    def transactions(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        ids = select(Connection.id).where(visible(a))
        return [tx_view(t) for t in session.scalars(select(Transaction).where(Transaction.ledger_id.in_(ids)))]

    @app.get("/api/transactions/{tid}")
    def transaction(tid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        return tx_view(get_tx(tid, a, session)[0])

    @app.post("/api/transactions/{tid}/approve")
    def approve(tid: str, body: Signature, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        t, c = get_tx(tid, a, session)
        if a.id != c.customer_id:
            raise HTTPException(403, "customer required")
        if t.state == "approved" and t.customer_signature == body.signature:
            return json.loads(t.receipt)
        if t.state != "pending":
            raise HTTPException(409, "not pending")
        e = json.loads(t.envelope)
        certs = check_envelope(e, c, session)
        verify(certs["signing", "shopkeeper"], t.shopkeeper_signature, crypto.canonicalize(e))
        verify(certs["signing", "customer"], body.signature, crypto.canonicalize(e))
        sigs = {"shopkeeper": t.shopkeeper_signature, "customer": body.signature}
        record_hash = crypto.transaction_hash(e, sigs)
        # CAS works in SQLite and PostgreSQL: concurrent competing approvals cannot
        # both consume the same ledger head; all state changes share this transaction.
        changed = session.execute(update(Connection).where(Connection.id == c.id, Connection.sequence == e["sequence"] - 1, Connection.head_hash == e["previous_hash"]).values(sequence=e["sequence"], head_hash=record_hash))
        if changed.rowcount != 1:
            raise HTTPException(409, "stale ledger head")
        receipt = {"version": 1, "envelope": e, "signatures": sigs, "record_hash": record_hash,
                   "certificates": {r: certs["signing", r].pem for r in sigs},
                   "encryption_certificates": {r: certs["encryption", r].pem for r in sigs},
                   "issuing_certificate": ca().issuing_certificate,
                   "finalization": {"recorded_at": int(time.time()), "type": "server-record", "independent_timestamp": False}}
        receipt["timestamp"] = ca().timestamp(record_hash, receipt["finalization"]["recorded_at"])
        changed = session.execute(update(Transaction).where(Transaction.id == t.id, Transaction.state == "pending").values(state="approved", customer_signature=body.signature, receipt=json.dumps(receipt), final_sequence=e["sequence"]))
        if changed.rowcount != 1:
            raise HTTPException(409, "not pending")
        return receipt

    def transition(tid, a, session, state):
        t, c = get_tx(tid, a, session)
        if a.id != (c.customer_id if state == "rejected" else c.shopkeeper_id):
            raise HTTPException(403, "wrong participant")
        result = session.execute(update(Transaction).where(Transaction.id == tid, Transaction.state == "pending").values(state=state))
        if result.rowcount != 1:
            raise HTTPException(409, "not pending")
        return {"id": tid, "state": state}

    @app.post("/api/transactions/{tid}/reject")
    def reject(tid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        return transition(tid, a, session, "rejected")

    @app.post("/api/transactions/{tid}/cancel")
    def cancel(tid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        return transition(tid, a, session, "cancelled")

    @app.get("/api/transactions/{tid}/receipt")
    def receipt(tid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        t, _ = get_tx(tid, a, session)
        if not t.receipt:
            raise HTTPException(409, "not finalized")
        return json.loads(t.receipt)

    # Enrollment endpoints below use proof of possession for both distinct keys.
    def challenge(cid, a, session):
        ch = session.get(Challenge, cid)
        if not ch or ch.account_id != a.id or ch.expires_at <= int(time.time()):
            raise HTTPException(400, "invalid challenge")
        return ch

    @app.post("/api/enrollment/challenge")
    def new_challenge(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        ch = Challenge(account_id=a.id, challenge=crypto.b64url_encode(secrets.token_bytes(32)), expires_at=int(time.time()) + 300)
        session.add(ch)
        session.flush()
        return {"id": ch.id, "challenge": ch.challenge, "expires_at": ch.expires_at}

    @app.post("/api/enrollment/encryption-challenge")
    def encryption_challenge(body: EncryptionChallenge, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        ch = challenge(body.challenge_id, a, session)
        try:
            key = serialization.load_der_public_key(crypto.b64url_decode(body.encryption_spki))
            crypto.require_encryption_key(key)
        except Exception:
            raise HTTPException(400, "invalid encryption key")
        secret = secrets.token_bytes(32)
        ch.encryption_hash = hashlib.sha256(secret).hexdigest()
        ch.encryption_spki = body.encryption_spki
        wrapped = key.encrypt(secret, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        return {"wrapped_challenge": crypto.b64url_encode(wrapped)}

    @app.post("/api/enrollment")
    def enroll(body: Enrollment, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        # Account-row no-op update serializes enrollment on both supported DBs.
        session.execute(update(Account).where(Account.id == a.id).values(display_name=a.display_name))
        ch = challenge(body.challenge_id, a, session)
        if session.scalar(select(Certificate).where(Certificate.account_id == a.id, Certificate.revoked == 0)):
            raise HTTPException(409, "one active device per account")
        try:
            if ch.encryption_spki != body.encryption_spki or not ch.encryption_hash or not secrets.compare_digest(ch.encryption_hash, hashlib.sha256(crypto.b64url_decode(body.encryption_proof)).hexdigest()):
                raise ValueError("encryption proof")
            key = serialization.load_der_public_key(crypto.b64url_decode(body.signing_spki))
            transcript = {"domain": "KhataSeal.enrollment", "version": 1, "challenge": ch.challenge, "account_id": a.id, "signing_spki": body.signing_spki, "encryption_spki": body.encryption_spki}
            crypto.verify_signature(key, body.proof, crypto.canonicalize(transcript))
        except Exception:
            raise HTTPException(400, "invalid proof of possession")
        pair = ca().issue_pair(a.id, crypto.b64url_decode(body.signing_spki), crypto.b64url_decode(body.encryption_spki))
        for purpose in ("signing", "encryption"):
            pem = pair[purpose]
            cert = x509.load_pem_x509_certificate(pem.encode())
            session.add(Certificate(serial=str(cert.serial_number), account_id=a.id, purpose=purpose, pem=pem, device_name=body.device_name))
        session.delete(ch)
        audit(session, a.id, "device.enrolled")
        return {purpose + "_certificate": pem for purpose, pem in pair.items()} | trust()

    @app.get("/api/trust")
    def trust():
        return {"root_certificate": ca().root_certificate, "issuing_certificate": ca().issuing_certificate, "crl": ca().crl_pem()}

    @app.get("/api/directory/{aid}")
    def directory(aid: str, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        # Only yourself or a party to an accepted ledger. Same 404 for strangers and
        # unknown IDs, so the endpoint cannot be used to discover accounts.
        linked = aid == a.id or session.scalar(select(Connection.id).where(
            Connection.state == "accepted",
            or_((Connection.shopkeeper_id == a.id) & (Connection.customer_id == aid),
                (Connection.customer_id == a.id) & (Connection.shopkeeper_id == aid))))
        other = session.get(Account, aid) if linked else None
        if not other:
            raise HTTPException(404, "account not found")
        certs = list(session.scalars(select(Certificate).where(Certificate.account_id == aid, Certificate.revoked == 0)))
        result = {c.purpose + "_certificate": c.pem for c in certs}
        if len(result) != 2:
            raise HTTPException(404, "no active device")
        for c in certs:
            trusted(c.serial, aid, c.purpose, session)
        return {"user": user(other), **result, **trust()}

    @app.post("/api/certificates/{serial}/revoke")
    def revoke(serial: str, body: Revoke, a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        ch = challenge(body.challenge_id, a, session)
        cert = session.get(Certificate, serial)
        if not cert or cert.account_id != a.id:
            raise HTTPException(404, "certificate not found")
        all_serials = list(session.scalars(select(Certificate.serial).where(Certificate.account_id == a.id).order_by(Certificate.serial)))
        for candidate in all_serials:
            session.execute(update(Certificate).where(Certificate.serial == candidate).values(revoked=Certificate.revoked))
        signer = session.scalar(select(Certificate).where(Certificate.account_id == a.id, Certificate.purpose == "signing", Certificate.revoked == 0))
        if not signer:
            raise HTTPException(400, "no active signing certificate")
        signer = trusted(signer.serial, a.id, "signing", session)
        verify(signer, body.proof, crypto.canonicalize({"domain": "KhataSeal.revoke", "version": 1, "challenge": ch.challenge, "account_id": a.id, "serial": serial}))
        # Revoke the device pair together; a half-revoked device cannot transact.
        for c in session.scalars(select(Certificate).where(Certificate.account_id == a.id, Certificate.revoked == 0)):
            c.revoked = 1
            ca().revoke(c.serial)
        session.delete(ch)
        audit(session, a.id, "device.revoked")
        return {"status": "revoked"}

    @app.get("/api/security")
    def security(a=Depends(current, scope="function"), session=Depends(db, scope="function")):
        certs = list(session.scalars(select(Certificate).where(Certificate.account_id == a.id)))
        return {"devices": [{"name": c.device_name, "active": not c.revoked} for c in certs if c.purpose == "signing"],
                "sessions": sessions(a, session),
                "certificates": [{"serial": c.serial, "purpose": c.purpose, "revoked": bool(c.revoked)} for c in certs],
                "events": [{"id": e.id, "kind": e.kind, "created_at": e.created_at} for e in session.scalars(select(SecurityEvent).where(SecurityEvent.account_id == a.id).order_by(SecurityEvent.created_at.desc()).limit(100))]}

    return app
