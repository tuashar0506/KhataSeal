"""Run each simulated attack against a throwaway app and print whether it was rejected.

Usage: PYTHONPATH=backend:backend/tests:scripts uv run python scripts/attack_demo.py
"""
import tempfile
from pathlib import Path

from khata.app import create_app
from khata.crypto import canonicalize, sign
from khata.database import Base
from khata.pki import PKI, initialize_pki
from test_api import envelope, register, setup_ledger


def show(attack, response):
    rejected = response.status_code >= 400
    print(f"{'REJECTED' if rejected else 'ACCEPTED'}  {attack}: HTTP {response.status_code} {response.json().get('detail', '')}")
    return rejected


def main():
    with tempfile.TemporaryDirectory() as directory:
        root, password = Path(directory), b"demo-password-long-enough"
        initialize_pki(root / "pki", root / "offline.pem", password)
        app = create_app(f"sqlite:///{root}/demo.db", PKI(root / "pki", password), False)
        Base.metadata.create_all(app.state.engine)
        shop, customer, shop_user, customer_user, connection, keys = setup_ledger(app)
        stranger, _ = register(app, "customer", "stranger")

        entry = envelope(shop_user, customer_user, connection, keys)
        signature = sign(keys["shopkeeper"][0], canonicalize(entry))
        results = [
            show("Tampered entry", shop.post("/api/transactions", json={
                "envelope": dict(entry, expires_at=entry["expires_at"] + 1), "signature": signature})),
            show("Shop entry signed with the customer's key", shop.post("/api/transactions", json={
                "envelope": entry, "signature": sign(keys["customer"][0], canonicalize(entry))})),
        ]
        created = shop.post("/api/transactions", json={"envelope": entry, "signature": signature})
        assert created.status_code == 201, created.text
        approve = f"/api/transactions/{entry['id']}/approve"
        approval = {"signature": sign(keys["customer"][0], canonicalize(entry))}
        results.append(show("Stranger approves the entry", stranger.post(approve, json=approval)))
        results.append(show("Stranger reads a certificate", stranger.get(f"/api/directory/{customer_user['id']}")))
        assert customer.post(approve, json=approval).status_code == 200

        replay = dict(entry, id="00000000-0000-4000-8000-000000000001")
        results.append(show("Replay of an old ledger position", shop.post("/api/transactions", json={
            "envelope": replay, "signature": sign(keys["shopkeeper"][0], canonicalize(replay))})))

        print(f"\n{sum(results)}/{len(results)} attacks rejected")
        return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
