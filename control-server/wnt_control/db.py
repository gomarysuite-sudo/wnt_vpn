import os
import time
import uuid

from argon2 import PasswordHasher
from sqlalchemy import BigInteger, Boolean, ForeignKey, Integer, JSON, String, UniqueConstraint, create_engine, event, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

hasher = PasswordHasher()

def uid():
    return str(uuid.uuid4())

def now():
    return int(time.time())

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret: Mapped[str | None] = mapped_column(String(512), nullable=True)
    totp_last_step: Mapped[int] = mapped_column(BigInteger, nullable=False, default=-1, server_default="-1")

class AuthSession(Base):
    __tablename__ = "auth_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[int] = mapped_column(Integer, index=True)

class Server(Base):
    __tablename__ = "servers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(100))
    region: Mapped[str] = mapped_column(String(64))
    endpoint: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(32))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    block_p2p: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    p2p_revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")

class Grant(Base):
    __tablename__ = "server_grants"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True)

class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    platform: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

class PeerIntent(Base):
    """Desired WireGuard peer state, not evidence that a VPN node applied it."""
    __tablename__ = "peer_intents"
    __table_args__ = (UniqueConstraint("device_id", "server_id", name="uq_peer_device_server"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), nullable=False, index=True)
    public_key: Mapped[str] = mapped_column(String(44), nullable=False, unique=True)
    desired_action: Mapped[str] = mapped_column(String(16), nullable=False, default="add")
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

class AgentReceipt(Base):
    """Signed observation that a live peer was absent. Not proof of durable revocation."""
    __tablename__ = "agent_receipts"
    intent_id: Mapped[str] = mapped_column(ForeignKey("peer_intents.id", ondelete="CASCADE"), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    receipt_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    result_status: Mapped[str] = mapped_column(String(48))
    observed_at: Mapped[int] = mapped_column(BigInteger)
    imported_at: Mapped[int] = mapped_column(BigInteger)

class NodeIdentity(Base):
    """Manually pinned Ed25519 public key for verifying one VPS's receipts."""
    __tablename__ = "node_identities"
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True)
    public_key_pem: Mapped[str] = mapped_column(String(512))
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    registered_at: Mapped[int] = mapped_column(BigInteger, default=now)

class Report(Base):
    __tablename__ = "diagnostic_reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"))
    server_id: Mapped[str | None] = mapped_column(ForeignKey("servers.id"), nullable=True)
    app_version: Mapped[str] = mapped_column(String(32))
    engine_version: Mapped[str] = mapped_column(String(32))
    platform: Mapped[str] = mapped_column(String(16))
    network: Mapped[str] = mapped_column(String(16))
    protocol: Mapped[str] = mapped_column(String(32))
    engine: Mapped[str] = mapped_column(String(24))
    events: Mapped[list] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    created_at: Mapped[int] = mapped_column(Integer, default=now, index=True)

class Audit(Base):
    __tablename__ = "admin_audit"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    actor_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(40))
    subject_id: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[int] = mapped_column(Integer, default=now)

class RateBucket(Base):
    __tablename__ = "rate_buckets"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, index=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False)

class Database:
    def __init__(self, url=None):
        url = url or os.environ["WNT_DATABASE_URL"]
        self.engine = create_engine(url, pool_pre_ping=True)
        if self.engine.dialect.name == "sqlite":
            @event.listens_for(self.engine, "connect")
            def enable_foreign_keys(connection, _):
                cursor = connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()
        self.session = sessionmaker(self.engine, expire_on_commit=False)

    def initialize(self):
        # Development schema only. Add reviewed Alembic migrations before production.
        Base.metadata.create_all(self.engine)

def bootstrap_admin(db, username, password):
    if not 12 <= len(password) <= 256:
        raise ValueError("Password must contain 12–256 characters")
    if not username.isascii() or not 3 <= len(username) <= 64 or not all(c.isalnum() or c in "_.-" for c in username):
        raise ValueError("Invalid username")
    with db.session.begin() as s:
        if s.scalar(select(User.id).where(User.role == "admin")) is not None:
            raise ValueError("An administrator already exists")
        user = User(username=username.lower(), password_hash=hasher.hash(password), role="admin")
        s.add(user)
        s.flush()
        return user.id
