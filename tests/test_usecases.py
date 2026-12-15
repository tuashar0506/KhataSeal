"""Three fictional API/crypto demonstrations; never connects to a running database."""
import pytest

from backend.tests.test_api import env, setup_ledger, envelope  # noqa: F401
from khata.crypto import canonicalize, decrypt_payload, encrypt_payload, sign
from verifier.verify_receipt import verify_ledger, verify_receipt


@pytest.mark.parametrize(
    "scenario,entries,expected_balances",
    [
        ("grocery", [("credit", 125050)], [125050]),
        (
            "wholesale",
            [("credit", 10000000), ("repayment", 2500000), ("repayment", 1500000)],
            [10000000, 7500000, 6000000],
        ),
        (
            "repair",
            [("credit", 500000), ("repayment", 100000), ("repayment", 400000)],
            [500000, 400000, 0],
        ),
    ],
)
def test_real_world_usecase(env, scenario, entries, expected_balances):
    shop, customer, shop_account, customer_account, connection, keys = setup_ledger(env)
    receipts = []
    balances = {"shopkeeper": 0, "customer": 0}
    trust = shop.get("/api/trust").json()
    for (kind, amount), expected in zip(entries, expected_balances, strict=True):
        current = shop.get(f'/api/ledgers/{connection["id"]}').json()
        template = envelope(shop_account, customer_account, connection, keys)
        metadata = {
            key: value
            for key, value in template.items()
            if key not in {"nonce", "ciphertext", "wrapped_keys", "key_commitment"}
        }
        metadata.update(sequence=current["sequence"] + 1, previous_hash=current["head_hash"])
        payload = {
            "version": 1,
            "kind": kind,
            "amount_paisa": amount,
            "description": f"Fictional {scenario} {kind}",
            "reverses": None,
        }
        encrypted = encrypt_payload(
            metadata, payload, {role: keys[role][1].public_key() for role in keys}
        ).model_dump()
        response = shop.post(
            "/api/transactions",
            json={
                "envelope": encrypted,
                "signature": sign(keys["shopkeeper"][0], canonicalize(encrypted)),
            },
        )
        assert response.status_code == 201, response.text
        # Each recipient independently decrypts and reviews before authorizing.
        for role in keys:
            assert decrypt_payload(encrypted, role, keys[role][1]).model_dump() == payload
        response = customer.post(
            f'/api/transactions/{encrypted["id"]}/approve',
            json={"signature": sign(keys["customer"][0], canonicalize(encrypted))},
        )
        assert response.status_code == 200, response.text
        receipt = response.json()
        verify_receipt(
            receipt, trust["root_certificate"], trust["issuing_certificate"], trust["crl"]
        )
        receipts.append(receipt)
        for role in keys:
            verified = decrypt_payload(receipt["envelope"], role, keys[role][1])
            balances[role] += verified.amount_paisa * (1 if verified.kind == "credit" else -1)
            assert balances[role] == expected
        verify_ledger(
            receipts,
            trust["root_certificate"],
            trust["issuing_certificate"],
            trust["crl"],
            expected_head=receipt["record_hash"],
        )
    current = customer.get(f'/api/ledgers/{connection["id"]}').json()
    assert current["sequence"] == len(entries)
    assert current["head_hash"] == receipts[-1]["record_hash"]
