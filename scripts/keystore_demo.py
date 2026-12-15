"""Synthetic, temporary password-protected PKCS#12 coursework demonstration.

Not a server key escrow feature. No key material is written to the repository.
"""
import secrets
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


def main():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic keystore demo")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(seconds=1)).not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    password = secrets.token_urlsafe(32).encode()
    protected = pkcs12.serialize_key_and_certificates(
        b"synthetic-signing-key", key, certificate, None,
        serialization.BestAvailableEncryption(password),
    )
    with TemporaryDirectory(prefix="khata-keystore-") as directory:
        path = Path(directory) / "synthetic.p12"
        path.write_bytes(protected)
        path.chmod(0o600)
        restored, restored_cert, _ = pkcs12.load_key_and_certificates(path.read_bytes(), password)
        if restored is None or restored_cert is None:
            raise RuntimeError("Missing restored key/certificate.")
        if restored.public_key().public_numbers() != key.public_key().public_numbers():
            raise RuntimeError("Restored key mismatch.")
        try:
            pkcs12.load_key_and_certificates(protected, b"incorrect-passphrase")
        except ValueError:
            print("PASS: encrypted PKCS#12 round-trip; wrong passphrase rejected; temporary file removed.")
        else:
            raise RuntimeError("Wrong password unexpectedly accepted.")


if __name__ == "__main__":
    main()
