import hashlib
import importlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from khata.app import create_app
from khata.database import Base, Connection, ConnectionInvitation, database
from test_api import register


@pytest.fixture
def env(tmp_path):
    app = create_app(f"sqlite:///{tmp_path}/test.db", secure_cookies=False)
    Base.metadata.create_all(app.state.engine)
    return app


@pytest.fixture
def setup(env):
    owner, _ = register(env, "shopkeeper", "owner")
    customer, account = register(env, "customer", "customer")
    shop = owner.post("/api/shops", json={"name": "Shop"}).json()
    return owner, customer, account, shop


def issue(owner, shop):
    response = owner.post(f'/api/shops/{shop["id"]}/invitations')
    assert response.status_code == 201, response.text
    assert "email" not in response.text
    return {"token": response.json()["token"]}


@pytest.mark.parametrize("role", ["shopkeeper", "customer"])
def test_profile(env, role):
    client, account = register(env, role, "self")
    other, original = register(env, "customer", "other")
    response = client.patch("/api/auth/me", json={"display_name": "  New name  "})
    assert response.json() == dict(account, display_name="New name")
    for body in ({"display_name": " "}, {"display_name": "x" * 101},
                 {"display_name": "ok", "email": "x@y.test"},
                 {"display_name": "ok", "role": "shopkeeper"},
                 {"display_name": "ok", "id": original["id"]}):
        assert client.patch("/api/auth/me", json=body).status_code == 422
    csrf = client.headers.pop("X-CSRF-Token")
    assert client.patch("/api/auth/me", json={"display_name": "bad"}).status_code == 403
    client.headers["X-CSRF-Token"] = csrf
    assert client.patch("/api/auth/me", json={"display_name": "bad"}, headers={"Origin": "https://evil.test"}).status_code == 403
    assert other.get("/api/auth/me").json() == original


def test_invitation_access_and_preview(env, setup):
    owner, customer, _, shop = setup
    stranger, _ = register(env, "shopkeeper", "stranger")
    path = f'/api/shops/{shop["id"]}/invitations'
    assert stranger.post(path).status_code == 404
    assert customer.post(path).status_code == 403
    assert TestClient(env).post(path).status_code == 401
    body = issue(owner, shop)
    with env.state.session_factory() as db:
        invitation = db.scalar(select(ConnectionInvitation))
        assert invitation.token_hash == hashlib.sha256(body["token"].encode()).hexdigest()
        assert body["token"] not in str(invitation.__dict__)
    response = customer.post("/api/connection-invitations/preview", json=body)
    assert response.json()["status"] == "available"
    assert "email" not in response.text
    assert owner.post("/api/connection-invitations/preview", json=body).status_code == 403
    with env.state.session_factory() as db:
        assert db.scalar(select(Connection)) is None
        assert db.scalar(select(ConnectionInvitation)).used_by is None
    for endpoint in ("preview", "accept"):
        path = f"/api/connection-invitations/{endpoint}"
        assert TestClient(env).post(path, json=body).status_code == 401
        assert customer.post(path, json=body, headers={"X-CSRF-Token": ""}).status_code == 403
        assert customer.post(path, json=body, headers={"Origin": "https://evil.test"}).status_code == 403
        assert customer.post(path, json={"token": "invalid"}).status_code == 404


@pytest.mark.parametrize("existing", [None, "pending", "accepted"])
def test_accept_and_retry(env, setup, existing):
    owner, customer, account, shop = setup
    previous = None
    if existing:
        previous = owner.post("/api/connections", json={"shop_id": shop["id"], "customer_email": account["email"]}).json()
        if existing == "accepted":
            customer.post(f'/api/connections/{previous["id"]}/accept')
            with env.state.session_factory() as db:
                saved = db.get(Connection, previous["id"])
                saved.sequence, saved.head_hash = 7, "a" * 64
                db.commit()
            previous.update(sequence=7, head_hash="a" * 64)
        duplicate = owner.post("/api/connections", json={"shop_id": shop["id"], "customer_email": account["email"]})
        assert duplicate.status_code == 409
        assert duplicate.json()["detail"] == f"connection already {existing}"
    body = issue(owner, shop)
    preview = customer.post("/api/connection-invitations/preview", json=body).json()
    assert preview["status"] == ("already_connected" if existing == "accepted" else "available")
    response = customer.post("/api/connection-invitations/accept", json=body)
    assert response.status_code == 200, response.text
    connection = response.json()
    assert connection["state"] == "accepted"
    assert connection["ledger_id"] == connection["id"]
    if previous:
        assert connection == dict(previous, state="accepted")
    with env.state.session_factory() as db:
        invitation = db.scalar(select(ConnectionInvitation))
        assert invitation.connection_id == connection["id"]
        invitation.expires_at = 0
        db.commit()
    assert customer.post("/api/connection-invitations/accept", json=body).json() == connection
    other, _ = register(env, "customer", "other")
    for endpoint in ("preview", "accept"):
        assert other.post(f"/api/connection-invitations/{endpoint}", json=body).status_code == 409


def test_expired_and_rollback(env, setup):
    owner, customer, _, shop = setup
    body = issue(owner, shop)
    with env.state.session_factory() as db:
        db.scalar(select(ConnectionInvitation)).expires_at = 0
        db.commit()
    for endpoint in ("preview", "accept"):
        assert customer.post(f"/api/connection-invitations/{endpoint}", json=body).status_code == 410
    with env.state.session_factory() as db:
        assert db.scalar(select(ConnectionInvitation)).used_by is None
        assert db.scalar(select(Connection)) is None
    # A failure after the claim must roll back the claim and connection together.
    body = issue(owner, shop)
    from sqlalchemy import event
    from sqlalchemy.exc import IntegrityError

    def fail_insert(mapper, connection, target):
        raise IntegrityError("forced", {}, Exception("forced"))

    event.listen(Connection, "before_insert", fail_insert)
    try:
        assert customer.post("/api/connection-invitations/accept", json=body).status_code == 409
    finally:
        event.remove(Connection, "before_insert", fail_insert)
    with env.state.session_factory() as db:
        invitation = db.scalar(select(ConnectionInvitation).where(
            ConnectionInvitation.token_hash == hashlib.sha256(body["token"].encode()).hexdigest()))
        assert invitation.used_by is None and invitation.connection_id is None
        assert db.scalar(select(Connection)) is None
    assert customer.post("/api/connection-invitations/preview", json=body).json()["status"] == "available"
    assert customer.post("/api/connection-invitations/accept", json=body).status_code == 200


def test_concurrent_redemption(env, setup):
    owner, customer, _, shop = setup
    other, _ = register(env, "customer", "other")
    body = issue(owner, shop)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda client: client.post("/api/connection-invitations/accept", json=body), (customer, other)))
    assert sorted(response.status_code for response in responses) == [200, 409]
    with env.state.session_factory() as db:
        assert len(list(db.scalars(select(Connection)))) == 1
        invitation = db.scalar(select(ConnectionInvitation))
        assert invitation.used_by and invitation.connection_id


def test_concurrent_same_pair_different_invitations(env, setup):
    owner, customer, _, shop = setup
    bodies = [issue(owner, shop), issue(owner, shop)]
    # Separate clients sharing the same authenticated cookie session.
    retry = TestClient(env)
    retry.cookies.update(customer.cookies)
    retry.headers["X-CSRF-Token"] = customer.headers["X-CSRF-Token"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda item: item[0].post(
            "/api/connection-invitations/accept", json=item[1]), zip((customer, retry), bodies)))
    assert [response.status_code for response in responses] == [200, 200]
    assert responses[0].json() == responses[1].json()
    with env.state.session_factory() as db:
        assert len(list(db.scalars(select(Connection)))) == 1
        assert all(invitation.connection_id == responses[0].json()["id"]
                   for invitation in db.scalars(select(ConnectionInvitation)))


@pytest.mark.parametrize("fresh", [True, False])
def test_migration(tmp_path, fresh):
    engine, _ = database(f"sqlite:///{tmp_path}/migration.db")
    tables = list(Base.metadata.sorted_tables)
    Base.metadata.create_all(engine, tables=tables if fresh else [
        table for table in tables if table.name != "connection_invitations"])
    migration = importlib.import_module("migrations.versions.0002_connection_invitations")
    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            migration.upgrade()
    inspector = inspect(engine)
    assert "connection_invitations" in inspector.get_table_names()
    assert any(item["column_names"] == ["token_hash"] for item in inspector.get_unique_constraints("connection_invitations"))
