#!/usr/bin/env python3
"""Independent offline receipt verification (no server imports or network)."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from khata.crypto import canonicalize, transaction_hash, verify_signature
from khata.pki import validate_certificate, verify_timestamp
from khata.schemas import Checkpoint, Envelope, Signatures


def verify_ledger(receipts, trusted_root, issuer, crl, *, ledger_id=None,
                  expected_head=None, checkpoint=None):
    """Verify a complete genesis-to-head chain, optionally a signed checkpoint.

    expected_head must be an independently retained hash to detect suffix deletion.
    checkpoint = {statement: Checkpoint, signature: b64url, certificate: PEM}.
    """
    previous = "0" * 64
    participants = None
    for sequence, receipt in enumerate(receipts, 1):
        envelope = Envelope.model_validate(receipt["envelope"])
        if ledger_id is None:
            ledger_id = envelope.ledger_id
        parties = (envelope.shopkeeper_id, envelope.customer_id)
        if participants is None:
            participants = parties
        if (envelope.ledger_id != ledger_id or parties != participants
                or envelope.sequence != sequence or envelope.previous_hash != previous):
            raise ValueError("ledger chain mismatch")
        previous = verify_receipt(receipt, trusted_root, issuer, crl)
    if expected_head is not None and previous != expected_head:
        raise ValueError("expected head mismatch")
    if checkpoint is not None:
        statement = Checkpoint.model_validate(checkpoint["statement"])
        if (statement.ledger_id != ledger_id or statement.sequence != len(receipts)
                or statement.head_hash != previous or not participants
                or statement.account_id not in participants):
            raise ValueError("checkpoint does not bind this ledger head/participant")
        cert = validate_certificate(checkpoint["certificate"], trusted_root, issuer, crl,
                                    purpose="signing", account_id=statement.account_id,
                                    serial=statement.signing_certificate)
        verify_signature(cert.public_key(), checkpoint["signature"], canonicalize(statement))
    return previous


def verify_receipt(receipt, trusted_root, issuer, crl):
    if type(receipt.get("version")) is not int or receipt["version"] != 1:
        raise ValueError("unsupported receipt version")
    # Embedded trust material cannot override the externally provisioned anchor.
    for field in ("root_certificate", "root"):
        if field in receipt and receipt[field].strip() != trusted_root.strip():
            raise ValueError("substituted root")
    envelope = Envelope.model_validate(receipt["envelope"])
    signatures = Signatures.model_validate(receipt["signatures"])
    digest = transaction_hash(envelope, signatures)
    if receipt["record_hash"] != digest:
        raise ValueError("record hash mismatch")
    # Without a token, fall back to the strict current-status check.
    signed_at = None
    if "timestamp" in receipt:
        signed_at = verify_timestamp(receipt["timestamp"], digest, trusted_root, issuer, crl)
        if not envelope.created_at - 60 <= receipt["timestamp"]["time"] <= envelope.expires_at:
            raise ValueError("timestamp outside entry lifetime")
    for party in ("shopkeeper", "customer"):
        for purpose, field, refs in (
            ("signing", "certificates", envelope.signing_certificates),
            ("encryption", "encryption_certificates", envelope.encryption_certificates),
        ):
            cert = validate_certificate(
                receipt[field][party], trusted_root, issuer, crl, purpose=purpose,
                account_id=getattr(envelope, party + "_id"), serial=getattr(refs, party), signed_at=signed_at)
            if purpose == "signing":
                verify_signature(cert.public_key(), getattr(signatures, party), canonicalize(envelope))
    return digest


def main():
    parser = argparse.ArgumentParser(description="Verify coursework receipt against an externally pinned root and fresh CRL")
    parser.add_argument("receipt")
    parser.add_argument("--root", required=True, help="Previously trusted root PEM, not receipt-supplied")
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--crl", required=True)
    parser.add_argument("--ledger", action="store_true", help="Input is a complete ordered JSON receipt array")
    parser.add_argument("--expected-head", help="Independently retained ledger head")
    parser.add_argument("--checkpoint", help="Participant-signed checkpoint JSON (ledger mode)")
    args = parser.parse_args()
    try:
        inputs = (json.loads(Path(args.receipt).read_text()), Path(args.root).read_text(),
                  Path(args.issuer).read_text(), Path(args.crl).read_text())
        if args.ledger:
            digest = verify_ledger(*inputs, expected_head=args.expected_head,
                                   checkpoint=json.loads(Path(args.checkpoint).read_text()) if args.checkpoint else None)
        else:
            if args.expected_head or args.checkpoint:
                raise ValueError("head/checkpoint requires --ledger")
            digest = verify_receipt(*inputs)
    except Exception as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(f"VALID signatures, chain and certificate status: {digest}")
    print("Not proof of plaintext, ledger completeness, or independently attested time.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
