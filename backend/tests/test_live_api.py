"""Real TCP regression: TestClient waits for cleanup and hides late commits."""
import asyncio
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import socket
import threading

import httpx
import pytest
from sqlalchemy import event
import uvicorn

from khata.app import create_app
from khata.crypto import b64url_encode
from khata.database import Base
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def test_live_response_waits_for_commit_and_immediate_chains(tmp_path):
    app = create_app(f"sqlite:///{tmp_path}/live.db", secure_cookies=False)
    Base.metadata.create_all(app.state.engine)
    started = threading.Event()

    class Server(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets)
            started.set()

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    server = Server(uvicorn.Config(app, log_level="error", lifespan="off"))
    thread = threading.Thread(target=lambda: asyncio.run(server.serve(sockets=[sock])), daemon=True)
    thread.start()
    assert started.wait(10), "Uvicorn startup failed"
    commit_entered, release_commit = threading.Event(), threading.Event()

    def block_challenge_commit(session):
        commit_entered.set()
        assert release_commit.wait(10), "test did not release commit barrier"

    try:
        # Disable keepalive so following requests do not accidentally wait behind
        # request cleanup on the previous HTTP connection.
        options = {"base_url": f"http://127.0.0.1:{port}", "limits": httpx.Limits(max_keepalive_connections=0), "timeout": 15}
        with httpx.Client(**options) as shopkeeper, httpx.Client(**options) as customer:
            accounts = []
            for client, role in ((shopkeeper, "shopkeeper"), (customer, "customer")):
                response = client.post("/api/auth/register", json={"email": f"{role}@live.test", "password": "live-password-long", "display_name": role, "role": role})
                assert response.status_code == 201, response.text
                accounts.append(response.json())
                client.headers["X-CSRF-Token"] = client.cookies["khata_csrf"]
                assert client.get("/api/auth/me").json()["id"] == response.json()["id"]
            shop = shopkeeper.post("/api/shops", json={"name": "Live shop"})
            assert shop.status_code == 201, shop.text
            assert shopkeeper.get("/api/shops").json()[0]["id"] == shop.json()["id"]
            connection = shopkeeper.post("/api/connections", json={"shop_id": shop.json()["id"], "customer_email": accounts[1]["email"]})
            assert connection.status_code == 201, connection.text
            cid = connection.json()["id"]
            assert customer.get("/api/connections").json()[0]["id"] == cid
            assert customer.post(f"/api/connections/{cid}/accept").status_code == 200
            assert shopkeeper.get(f"/api/ledgers/{cid}").status_code == 200

            # Deterministic proof: success headers/body cannot escape while
            # transaction commit is deliberately held behind a test-only gate.
            event.listen(app.state.session_factory.class_, "before_commit", block_challenge_commit)
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(customer.post, "/api/enrollment/challenge")
                    try:
                        assert commit_entered.wait(10)
                        with pytest.raises(TimeoutError):
                            pending.result(timeout=0.2)
                    finally:
                        release_commit.set()
                    challenge = pending.result()
                    assert challenge.status_code == 200, challenge.text
            finally:
                release_commit.set()
                event.remove(app.state.session_factory.class_, "before_commit", block_challenge_commit)

            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            spki = b64url_encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
            for _ in range(5):
                response = customer.post("/api/enrollment/encryption-challenge", json={"challenge_id": challenge.json()["id"], "encryption_spki": spki})
                assert response.status_code == 200, response.text
                challenge = customer.post("/api/enrollment/challenge")
                assert challenge.status_code == 200
    finally:
        release_commit.set()
        server.should_exit = True
        thread.join(10)
        sock.close()
        app.state.engine.dispose()
        assert not thread.is_alive(), "Uvicorn did not stop"
