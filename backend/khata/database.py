"""Portable persistence; ledger compare-and-swap is the serialization point."""
import uuid
import time
from sqlalchemy import create_engine, String, Integer, Text, ForeignKey, UniqueConstraint, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def uid():
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    display_name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))
    password: Mapped[str] = mapped_column(Text)


class Session(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    csrf: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[int] = mapped_column(Integer)


class Shop(Base):
    __tablename__ = "shops"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    owner_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    name: Mapped[str] = mapped_column(String(100))


class Connection(Base):
    __tablename__ = "connections"
    __table_args__ = (UniqueConstraint("shop_id", "customer_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    shop_id: Mapped[str] = mapped_column(ForeignKey("shops.id"))
    shopkeeper_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    customer_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    state: Mapped[str] = mapped_column(String(20), default="pending")
    sequence: Mapped[int] = mapped_column(Integer, default=0)
    head_hash: Mapped[str] = mapped_column(String(64), default="0" * 64)


class ConnectionInvitation(Base):
    __tablename__ = "connection_invitations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    shop_id: Mapped[str] = mapped_column(ForeignKey("shops.id"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    created_at: Mapped[int] = mapped_column(Integer, default=lambda: int(time.time()))
    expires_at: Mapped[int] = mapped_column(Integer)
    used_by: Mapped[str | None] = mapped_column(ForeignKey("accounts.id"))
    connection_id: Mapped[str | None] = mapped_column(ForeignKey("connections.id"))
    used_at: Mapped[int | None] = mapped_column(Integer)


class Transaction(Base):
    __tablename__ = "transactions"
    __table_args__ = (UniqueConstraint("ledger_id", "final_sequence"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    ledger_id: Mapped[str] = mapped_column(ForeignKey("connections.id"))
    envelope: Mapped[str] = mapped_column(Text)
    shopkeeper_signature: Mapped[str] = mapped_column(Text)
    customer_signature: Mapped[str | None] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(20), default="pending")
    receipt: Mapped[str | None] = mapped_column(Text)
    final_sequence: Mapped[int | None] = mapped_column(Integer)


class Certificate(Base):
    __tablename__ = "certificates"
    serial: Mapped[str] = mapped_column(String(80), primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    purpose: Mapped[str] = mapped_column(String(20))
    pem: Mapped[str] = mapped_column(Text)
    revoked: Mapped[int] = mapped_column(Integer, default=0)
    device_name: Mapped[str] = mapped_column(String(100))


class Challenge(Base):
    __tablename__ = "challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    challenge: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[int] = mapped_column(Integer)
    encryption_hash: Mapped[str | None] = mapped_column(Text)
    encryption_spki: Mapped[str | None] = mapped_column(Text)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    kind: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[int] = mapped_column(Integer)


def database(url):
    engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 20} if url.startswith("sqlite") else {})
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def configure(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA journal_mode=WAL")
    return engine, sessionmaker(engine, expire_on_commit=False)
