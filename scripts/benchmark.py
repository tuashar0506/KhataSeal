"""Bounded synthetic cryptographic microbenchmark, not a load/capacity claim."""
import json
import platform
import statistics
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from khata.crypto import canonicalize, decrypt_payload, encrypt_payload, sign, verify_signature


def measure(operation, count=25):
    samples = []
    for _ in range(count):
        start = time.perf_counter()
        operation()
        samples.append((time.perf_counter() - start) * 1000)
    ordered = sorted(samples)
    return {"iterations": count, "median_ms": round(statistics.median(samples), 4),
            "p95_ms": round(ordered[int((count - 1) * .95)], 4)}


def main():
    if len(sys.argv) != 1:
        raise SystemExit("No parameters supported.")
    signing = ec.generate_private_key(ec.SECP256R1())
    encryption = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = int(time.time())
    metadata = {
        "version": 1, "domain": "KhataSeal.transaction", "id": str(uuid.uuid4()),
        "ledger_id": str(uuid.uuid4()), "shopkeeper_id": str(uuid.uuid4()),
        "customer_id": str(uuid.uuid4()),
        "signing_certificates": {"shopkeeper": "1", "customer": "2"},
        "encryption_certificates": {"shopkeeper": "3", "customer": "4"},
        "sequence": 1, "previous_hash": "0" * 64,
        "created_at": now, "expires_at": now + 600,
    }
    payload = {"version": 1, "kind": "credit", "amount_paisa": 12345,
               "description": "Synthetic benchmark", "reverses": None}
    keys = {role: encryption.public_key() for role in ("shopkeeper", "customer")}
    envelope = encrypt_payload(metadata, payload, keys)
    transcript = canonicalize(envelope)
    signature = sign(signing, transcript)
    cpu = next((line.split(":", 1)[1].strip()
                for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), "unknown")
    print(json.dumps({
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cpu": cpu, "machine": platform.machine(),
                        "memory_limit": Path("/sys/fs/cgroup/memory.max").read_text().strip()
                        if Path("/sys/fs/cgroup/memory.max").exists() else "unknown"},
        "hybrid_encrypt_two_wraps": measure(lambda: encrypt_payload(metadata, payload, keys)),
        "hybrid_decrypt_one_recipient": measure(lambda: decrypt_payload(envelope, "customer", encryption)),
        "sign": measure(lambda: sign(signing, transcript)),
        "verify": measure(lambda: verify_signature(signing.public_key(), signature, transcript)),
        "limitations": "Same process, warm keys, no network/database/browser/CA cost. Not an application capacity test.",
    }, indent=2))


if __name__ == "__main__":
    main()
