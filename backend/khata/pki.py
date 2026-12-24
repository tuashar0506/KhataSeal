"""Small pinned private PKI for coursework; root key is offline."""
import os
import fcntl
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from .crypto import canonicalize, require_encryption_key, require_signing_key, sign, verify_signature

ACCOUNT_OID = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")


def now():
    return datetime.now(timezone.utc)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def usage(ca=False, signing=False, encryption=False):
    return x509.KeyUsage(signing, False, encryption, False, False, ca, ca, False, False)


def certificate(subject, issuer, public_key, issuer_key, ca=False, path_length=None, account=None, signing=False):
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
               .public_key(public_key).serial_number(x509.random_serial_number())
               .not_valid_before(now() - timedelta(minutes=1)).not_valid_after(now() + timedelta(days=365 if not ca else 3650))
               .add_extension(x509.BasicConstraints(ca, path_length), True)
               .add_extension(usage(ca, signing, not ca and not signing), True))
    if account:
        builder = builder.add_extension(x509.UnrecognizedExtension(ACCOUNT_OID, account.encode()), False)
    return builder.sign(issuer_key, hashes.SHA256())


def write_secret(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def initialize_pki(state_dir, root_key_path, password: bytes):
    state = Path(state_dir)
    root_path = Path(root_key_path).resolve()
    if root_path.is_relative_to(state.resolve()):
        raise ValueError("root private key must be outside runtime PKI directory")
    if len(password) < 12:
        raise ValueError("issuing-key password must be at least 12 bytes")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(state.iterdir()):
        raise ValueError("PKI directory must be empty")
    root_key, issuing_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KhataSeal coursework root")])
    issuing_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KhataSeal issuing CA")])
    root = certificate(root_name, None, root_key.public_key(), root_key, ca=True, path_length=1)
    issuing = certificate(issuing_name, root, issuing_key.public_key(), root_key, ca=True, path_length=0)
    encryption = serialization.BestAvailableEncryption(password)
    write_secret(root_path, root_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption))
    write_secret(state / "issuing-key.pem", issuing_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption))
    (state / "root.pem").write_text(pem(root))
    (state / "issuing.pem").write_text(pem(issuing))
    PKI(state, password)._write_crl([])


def verify_issued(cert, issuer):
    if cert.issuer != issuer.subject:
        raise ValueError("issuer mismatch")
    require_signing_key(issuer.public_key())
    issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


def valid_time(cert, at):
    if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
        raise ValueError("certificate outside validity interval")


def validate_certificate(certificate_pem, root_pem, issuing_pem, crl_pem, *, purpose, account_id=None, serial=None, at=None,
                         signed_at=None):
    """Validate against caller-supplied TRUSTED root, never a receipt root.

    signed_at must come from a verified timestamp (see verify_timestamp). The leaf
    is then judged at that moment, so later expiry or revocation does not erase
    history. CA certificates and the CRL itself must still be current.
    """
    at = at or now()
    root, issuer, leaf = [x509.load_pem_x509_certificate(v.encode() if isinstance(v, str) else v)
                          for v in (root_pem, issuing_pem, certificate_pem)]
    for cert in (root, issuer, leaf):
        valid_time(cert, signed_at if signed_at and cert is leaf else at)
        for extension in cert.extensions:
            if extension.critical and extension.oid not in (
                x509.ExtensionOID.BASIC_CONSTRAINTS, x509.ExtensionOID.KEY_USAGE
            ):
                raise ValueError("unsupported critical certificate extension")
    verify_issued(root, root)
    verify_issued(issuer, root)
    verify_issued(leaf, issuer)
    for cert, required_path in ((root, 1), (issuer, 0)):
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not bc.ca or bc.path_length != required_path or not ku.key_cert_sign or not ku.crl_sign:
            raise ValueError("invalid CA constraints")
    if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("leaf is a CA")
    ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    if purpose == "signing":
        require_signing_key(leaf.public_key())
        if not ku.digital_signature or ku.key_encipherment or ku.key_cert_sign or ku.crl_sign:
            raise ValueError("invalid signing usage")
    elif purpose == "encryption":
        require_encryption_key(leaf.public_key())
        if not ku.key_encipherment or ku.digital_signature or ku.key_cert_sign or ku.crl_sign:
            raise ValueError("invalid encryption usage")
    else:
        raise ValueError("unknown certificate purpose")
    if account_id is not None:
        binding = leaf.extensions.get_extension_for_oid(ACCOUNT_OID).value
        if not isinstance(binding, x509.UnrecognizedExtension) or binding.value != account_id.encode():
            raise ValueError("account mismatch")
    if serial is not None and str(leaf.serial_number) != str(serial):
        raise ValueError("serial mismatch")
    crl = x509.load_pem_x509_crl(crl_pem.encode() if isinstance(crl_pem, str) else crl_pem)
    if any(extension.critical for extension in crl.extensions):
        raise ValueError("unsupported critical CRL extension")
    if any(extension.critical for entry in crl for extension in entry.extensions):
        raise ValueError("unsupported critical CRL entry extension")
    issuer_key = issuer.public_key()
    if not isinstance(issuer_key, ec.EllipticCurvePublicKey):
        raise ValueError("invalid issuer key")
    if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer_key):
        raise ValueError("untrusted CRL")
    if crl.next_update_utc is None or not crl.last_update_utc <= at <= crl.next_update_utc:
        raise ValueError("stale CRL")
    revoked = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
    # Same-second revocation is accepted: the database serialises it after finalisation.
    if revoked is not None and (signed_at is None or revoked.revocation_date_utc < signed_at):
        raise ValueError("revoked certificate")
    return leaf


def timestamp_statement(record_hash, time):
    return canonicalize({"domain": "KhataSeal.timestamp", "version": 1, "record_hash": record_hash, "time": time})


def verify_timestamp(token, record_hash, root_pem, issuing_pem, crl_pem):
    """Return the signing time proven by a token from the platform timestamp key.

    This is not an independent authority: whoever holds that key can backdate.
    """
    root, issuer, leaf = [x509.load_pem_x509_certificate(v.encode())
                          for v in (root_pem, issuing_pem, token["certificate"])]
    moment = token["time"]
    if type(moment) is not int:
        raise ValueError("invalid timestamp")
    signed_at = datetime.fromtimestamp(moment, timezone.utc)
    if signed_at > now() + timedelta(seconds=60):
        raise ValueError("timestamp in the future")
    verify_issued(root, root)
    verify_issued(issuer, root)
    verify_issued(leaf, issuer)
    for cert in (root, issuer):
        valid_time(cert, now())
    valid_time(leaf, signed_at)
    purposes = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.TIME_STAMPING not in purposes:
        raise ValueError("not a timestamp certificate")
    crl = x509.load_pem_x509_crl(crl_pem.encode())
    if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
        raise ValueError("untrusted CRL")
    if crl.next_update_utc is None or not crl.last_update_utc <= now() <= crl.next_update_utc:
        raise ValueError("stale CRL")
    # A revoked timestamp key invalidates every token it ever signed.
    if crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None:
        raise ValueError("revoked timestamp certificate")
    verify_signature(leaf.public_key(), token["signature"], timestamp_statement(record_hash, moment))
    return signed_at


class PKI:
    def __init__(self, state_dir, password: bytes):
        self.state = Path(state_dir)
        self.root_certificate = (self.state / "root.pem").read_text()
        self.issuing_certificate = (self.state / "issuing.pem").read_text()
        self.issuer = x509.load_pem_x509_certificate(self.issuing_certificate.encode())
        loaded_key = serialization.load_pem_private_key((self.state / "issuing-key.pem").read_bytes(), password)
        issuer_key = self.issuer.public_key()
        if not isinstance(loaded_key, ec.EllipticCurvePrivateKey) or not isinstance(issuer_key, ec.EllipticCurvePublicKey):
            raise ValueError("invalid issuing key type")
        self.key = loaded_key
        if self.key.public_key().public_numbers() != issuer_key.public_numbers():
            raise ValueError("issuing key mismatch")
        self._password = password

    def _timestamp_key(self):
        """Load, or create once, a key that is only ever used for timestamps."""
        key_path, cert_path = self.state / "timestamp-key.pem", self.state / "timestamp.pem"
        with self._crl_lock():
            if not cert_path.exists():
                key = ec.generate_private_key(ec.SECP256R1())
                name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KhataSeal timestamp service")])
                cert = (x509.CertificateBuilder().subject_name(name).issuer_name(self.issuer.subject)
                        .public_key(key.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(now() - timedelta(minutes=1)).not_valid_after(now() + timedelta(days=1825))
                        .add_extension(x509.BasicConstraints(False, None), True)
                        .add_extension(usage(signing=True), True)
                        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), False)
                        .sign(self.key, hashes.SHA256()))
                key_path.unlink(missing_ok=True)
                write_secret(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.BestAvailableEncryption(self._password)))
                cert_path.write_text(pem(cert))
            return serialization.load_pem_private_key(key_path.read_bytes(), self._password), cert_path.read_text()

    def timestamp(self, record_hash, time):
        key, certificate_pem = self._timestamp_key()
        return {"time": time, "signature": sign(key, timestamp_statement(record_hash, time)),
                "certificate": certificate_pem}

    def issue_pair(self, account_id, signing_spki: bytes, encryption_spki: bytes):
        from .schemas import canonical_uuid
        canonical_uuid(account_id)
        signing = serialization.load_der_public_key(signing_spki)
        encryption = serialization.load_der_public_key(encryption_spki)
        require_signing_key(signing)
        require_encryption_key(encryption)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, account_id)])
        return {purpose: pem(certificate(subject, self.issuer, key, self.key, account=account_id, signing=purpose == "signing"))
                for purpose, key in (("signing", signing), ("encryption", encryption))}

    def _write_crl(self, revoked):
        builder = x509.CertificateRevocationListBuilder().issuer_name(self.issuer.subject).last_update(now() - timedelta(seconds=1)).next_update(now() + timedelta(days=7))
        for item in revoked:
            builder = builder.add_revoked_certificate(item)
        data = builder.sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
        fd, name = tempfile.mkstemp(prefix=".crl-", dir=self.state)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.state / "crl.pem")
            directory_fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    @contextmanager
    def _crl_lock(self):
        with (self.state / ".crl.lock").open("a+b") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    def _trusted_crl(self):
        crl = x509.load_pem_x509_crl(self.crl_pem().encode())
        if crl.issuer != self.issuer.subject or not crl.is_signature_valid(self.key.public_key()):
            raise ValueError("untrusted CRL")
        if any(extension.critical for extension in crl.extensions):
            raise ValueError("unsupported critical CRL extension")
        if any(extension.critical for entry in crl for extension in entry.extensions):
            raise ValueError("unsupported critical CRL entry extension")
        return crl

    def revoke(self, serial):
        with self._crl_lock():
            crl = self._trusted_crl()
            revoked = list(crl)
            if crl.get_revoked_certificate_by_serial_number(int(serial)) is None:
                revoked.append(x509.RevokedCertificateBuilder().serial_number(int(serial)).revocation_date(now()).build())
            self._write_crl(revoked)

    def renew_crl(self):
        """Preserve every revocation under a cross-process exclusive lock."""
        with self._crl_lock():
            self._write_crl(list(self._trusted_crl()))

    def crl_pem(self):
        return (self.state / "crl.pem").read_text()
