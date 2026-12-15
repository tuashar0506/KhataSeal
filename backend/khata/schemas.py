"""Strict wire models for KhataSeal v1."""
import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SAFE_INTEGER = 9007199254740991
Positive = Annotated[int, Field(strict=True, ge=1, le=SAFE_INTEGER)]
Timestamp = Annotated[int, Field(strict=True, ge=0, le=SAFE_INTEGER)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Parties(StrictModel):
    shopkeeper: str
    customer: str


class CertificateRefs(Parties):
    @field_validator("shopkeeper", "customer")
    @classmethod
    def serial(cls, value):
        if not re.fullmatch(r"[1-9][0-9]{0,47}", value):
            raise ValueError("expected positive decimal certificate serial")
        return value


class WrappedKeys(Parties):
    @field_validator("shopkeeper", "customer")
    @classmethod
    def wrapped(cls, value):
        from .crypto import b64url_decode
        if len(b64url_decode(value)) != 384:
            raise ValueError("RSA-3072 ciphertext must be 384 bytes")
        return value


class Signatures(Parties):
    @field_validator("shopkeeper", "customer")
    @classmethod
    def signature(cls, value):
        from .crypto import b64url_decode
        if len(b64url_decode(value)) != 64:
            raise ValueError("signature must be 64-byte P1363")
        return value


def canonical_uuid(value):
    if str(UUID(value)) != value:
        raise ValueError("expected lowercase canonical UUID")
    return value


class Envelope(StrictModel):
    version: Literal[1]
    domain: Literal["KhataSeal.transaction"]
    id: str
    ledger_id: str
    shopkeeper_id: str
    customer_id: str
    signing_certificates: CertificateRefs
    encryption_certificates: CertificateRefs
    sequence: Positive
    previous_hash: str
    created_at: Timestamp
    expires_at: Timestamp
    nonce: str
    ciphertext: str
    wrapped_keys: WrappedKeys
    key_commitment: str

    @field_validator("version", mode="before")
    @classmethod
    def version_integer(cls, value):
        if type(value) is not int:
            raise ValueError("version must be an integer")
        return value

    @field_validator("id", "ledger_id", "shopkeeper_id", "customer_id")
    @classmethod
    def uuid(cls, value):
        return canonical_uuid(value)

    @field_validator("previous_hash", "key_commitment")
    @classmethod
    def digest(cls, value):
        if not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError("expected lowercase SHA256 hex")
        return value

    @field_validator("nonce", "ciphertext")
    @classmethod
    def binary(cls, value, info):
        from .crypto import b64url_decode
        raw = b64url_decode(value)
        if (info.field_name == "nonce" and len(raw) != 12) or (
            info.field_name == "ciphertext" and not 16 <= len(raw) <= 1048576
        ):
            raise ValueError("invalid binary length")
        return value

    @model_validator(mode="after")
    def ordering(self):
        if self.expires_at <= self.created_at:
            raise ValueError("expiry must follow creation")
        if self.shopkeeper_id == self.customer_id:
            raise ValueError("parties must differ")
        return self


class Payload(StrictModel):
    version: Literal[1]
    kind: Literal["credit", "repayment", "reversal"]
    amount_paisa: Positive
    description: Annotated[str, Field(max_length=4096)]
    reverses: str | None

    @field_validator("version", mode="before")
    @classmethod
    def version_integer(cls, value):
        return Envelope.version_integer(value)

    @model_validator(mode="after")
    def reversal(self):
        if self.reverses is not None:
            canonical_uuid(self.reverses)
        if (self.kind == "reversal") != (self.reverses is not None):
            raise ValueError("only reversals require a referenced UUID")
        return self


class Checkpoint(StrictModel):
    """Optional participant assertion; not a server/TSA assertion."""
    version: Literal[1]
    domain: Literal["KhataSeal.checkpoint"]
    ledger_id: str
    sequence: Annotated[int, Field(strict=True, ge=0, le=SAFE_INTEGER)]
    head_hash: str
    account_id: str
    signing_certificate: str
    created_at: Timestamp

    @field_validator("version", mode="before")
    @classmethod
    def version_integer(cls, value):
        return Envelope.version_integer(value)

    @field_validator("ledger_id", "account_id")
    @classmethod
    def uuid(cls, value):
        return canonical_uuid(value)

    @field_validator("head_hash")
    @classmethod
    def digest(cls, value):
        return Envelope.digest(value)

    @field_validator("signing_certificate")
    @classmethod
    def serial(cls, value):
        return CertificateRefs.serial(value)
