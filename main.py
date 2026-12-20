"""Whisper me — FastAPI backend for an end-to-end encrypted chat MVP.

The server stores account metadata and encrypted message envelopes only. It never
receives message plaintext or a user's private RSA key.
"""
from __future__ import annotations

import base64
import hmac
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Generator

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    and_,
    create_engine,
    desc,
    func,
    inspect,
    or_,
    text,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, declarative_base, sessionmaker

load_dotenv()

APP_NAME = "Whisper me"
JWT_SECRET = os.getenv("JWT_SECRET", "").strip()
if len(JWT_SECRET) < 32:
    raise RuntimeError(
        "JWT_SECRET must be set to a random value of at least 32 characters. "
        "See .env.example and README.md."
    )
TOKEN_TTL_DAYS = int(os.getenv("TOKEN_TTL_DAYS", "14"))
REGISTRATION_CODE = os.getenv("REGISTRATION_CODE", "").strip()
PRESENCE_ONLINE_SECONDS = max(30, int(os.getenv("PRESENCE_ONLINE_SECONDS", "90")))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def normalize_database_url(raw_url: str) -> str:
    # Neon and other providers commonly supply one of these URL schemes.
    if raw_url.startswith("postgres://"):
        return "postgresql+psycopg://" + raw_url[len("postgres://") :]
    if raw_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + raw_url[len("postgresql://") :]
    return raw_url


DATABASE_URL = normalize_database_url(
    os.getenv("DATABASE_URL", "sqlite:///./whisper_local.db").strip()
)
_engine_options: dict = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    _engine_options["connect_args"] = {"check_same_thread": False}
engine = create_engine(DATABASE_URL, **_engine_options)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base = declarative_base()
password_hasher = PasswordHash.recommended()


class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String(32), unique=True, nullable=False, index=True)
    password_hash = Column(String(512), nullable=False)
    public_key = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)


class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sender_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    ciphertext = Column(Text, nullable=False)
    nonce = Column(String(128), nullable=False)
    key_for_sender = Column(Text, nullable=False)
    key_for_recipient = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    delivered_at = Column(DateTime(timezone=True), nullable=True)
    read_at = Column(DateTime(timezone=True), nullable=True)


def ensure_schema() -> None:
    """Create new tables and add receipt/presence columns to existing installs."""
    Base.metadata.create_all(bind=engine)
    sql_type = "TIMESTAMP WITH TIME ZONE" if engine.dialect.name == "postgresql" else "DATETIME"
    required_columns = {
        "users": {"last_seen_at"},
        "messages": {"delivered_at", "read_at"},
    }
    added: dict[str, set[str]] = {}
    with engine.begin() as connection:
        inspector = inspect(connection)
        for table_name, wanted in required_columns.items():
            existing = {column["name"] for column in inspector.get_columns(table_name)}
            for column_name in wanted - existing:
                # Names are fixed above; no user-provided SQL is interpolated here.
                connection.execute(
                    text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {sql_type}")
                )
                added.setdefault(table_name, set()).add(column_name)
                existing.add(column_name)
        # Existing rows predate these receipt/presence features; treating their
        # old message state as already delivered/read avoids fake unread badges.
        if "last_seen_at" in added.get("users", set()):
            connection.execute(text("UPDATE users SET last_seen_at = created_at WHERE last_seen_at IS NULL"))
        if "delivered_at" in added.get("messages", set()):
            connection.execute(text("UPDATE messages SET delivered_at = created_at WHERE delivered_at IS NULL"))
        if "read_at" in added.get("messages", set()):
            connection.execute(text("UPDATE messages SET read_at = created_at WHERE read_at IS NULL"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Keep the starter deploy simple. Use a versioned migration system before
    # making larger production schema changes.
    ensure_schema()
    yield


app = FastAPI(title=APP_NAME, version="1.2.0", lifespan=lifespan)
bearer_scheme = HTTPBearer(auto_error=False)
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")


class RegisterBody(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=10, max_length=128)
    public_key: str = Field(min_length=100, max_length=10000)
    invite_code: str | None = Field(default=None, max_length=256)

    @field_validator("username", mode="before")
    @classmethod
    def clean_username(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("username must be text")
        return value.strip().lower()


class LoginBody(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username", mode="before")
    @classmethod
    def clean_username(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("username must be text")
        return value.strip().lower()


class PublicKeyBody(BaseModel):
    public_key: str = Field(min_length=100, max_length=10000)


class MessageBody(BaseModel):
    recipient_username: str = Field(min_length=3, max_length=32)
    ciphertext: str = Field(min_length=1, max_length=16000)
    nonce: str = Field(min_length=1, max_length=128)
    key_for_sender: str = Field(min_length=1, max_length=4096)
    key_for_recipient: str = Field(min_length=1, max_length=4096)

    @field_validator("recipient_username", mode="before")
    @classmethod
    def clean_recipient(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("recipient_username must be text")
        return value.strip().lower()


class ReadBody(BaseModel):
    message_ids: list[int] = Field(min_length=1, max_length=100)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def validate_public_key(public_key_b64: str) -> str:
    try:
        der = base64.b64decode(public_key_b64, validate=True)
        key = serialization.load_der_public_key(der)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid public key") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise HTTPException(status_code=422, detail="RSA public key must be at least 2048 bits")
    return base64.b64encode(der).decode("ascii")


def decode_b64(value: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid base64 value: {field_name}") from exc


def create_access_token(user: User) -> str:
    now = utcnow()
    return jwt.encode(
        {"sub": user.id, "iat": now, "exp": now + timedelta(days=TOKEN_TTL_DAYS)},
        JWT_SECRET,
        algorithm="HS256",
    )


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def public_user(user: User) -> dict:
    last_seen = user.last_seen_at
    if last_seen is not None and last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    is_online = bool(
        last_seen is not None
        and (utcnow() - last_seen).total_seconds() <= PRESENCE_ONLINE_SECONDS
    )
    return {
        "id": user.id,
        "username": user.username,
        "public_key": user.public_key,
        "is_online": is_online,
        "last_seen_at": iso_utc(last_seen),
    }


def session_payload(user: User) -> dict:
    return {
        "access_token": create_access_token(user),
        "token_type": "bearer",
        "user": public_user(user),
    }


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
        user_id = claims.get("sub")
        if not user_id:
            raise ValueError("missing subject")
    except (jwt.InvalidTokenError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Account not found")
    return user


def message_payload(message: Message) -> dict:
    return {
        "id": message.id,
        "sender_id": message.sender_id,
        "recipient_id": message.recipient_id,
        "ciphertext": message.ciphertext,
        "nonce": message.nonce,
        "key_for_sender": message.key_for_sender,
        "key_for_recipient": message.key_for_recipient,
        "created_at": iso_utc(message.created_at),
        "delivered_at": iso_utc(message.delivered_at),
        "read_at": iso_utc(message.read_at),
    }


@app.get("/")
def root() -> dict:
    return {"service": APP_NAME, "status": "ok", "privacy": "message bodies are end-to-end encrypted"}


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterBody, db: Session = Depends(get_db)) -> dict:
    if not USERNAME_RE.fullmatch(body.username):
        raise HTTPException(status_code=422, detail="Use 3–32 letters, numbers, or underscores for username")
    if REGISTRATION_CODE and not hmac.compare_digest(body.invite_code or "", REGISTRATION_CODE):
        raise HTTPException(status_code=403, detail="Invalid registration code")
    public_key = validate_public_key(body.public_key)
    user = User(
        id=str(uuid.uuid4()),
        username=body.username,
        password_hash=password_hasher.hash(body.password),
        public_key=public_key,
        last_seen_at=utcnow(),
    )
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Username is already taken") from exc
    return session_payload(user)


@app.post("/api/auth/login")
def login(body: LoginBody, db: Session = Depends(get_db)) -> dict:
    if not USERNAME_RE.fullmatch(body.username):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    user = db.query(User).filter(User.username == body.username).first()
    if user is None or not password_hasher.verify(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    user.last_seen_at = utcnow()
    db.commit()
    db.refresh(user)
    return session_payload(user)


@app.get("/api/me")
def me(user: User = Depends(get_current_user)) -> dict:
    return public_user(user)


@app.post("/api/presence")
def heartbeat(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    user.last_seen_at = utcnow()
    db.commit()
    return {"ok": True, "last_seen_at": iso_utc(user.last_seen_at)}


@app.put("/api/me/public-key")
def update_my_public_key(
    body: PublicKeyBody,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    user.public_key = validate_public_key(body.public_key)
    db.add(user)
    db.commit()
    db.refresh(user)
    return public_user(user)


@app.get("/api/users/by-username/{username}")
def user_by_username(
    username: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    normalized = username.strip().lower()
    if not USERNAME_RE.fullmatch(normalized):
        raise HTTPException(status_code=404, detail="User not found")
    peer = db.query(User).filter(User.username == normalized).first()
    if peer is None:
        raise HTTPException(status_code=404, detail="User not found")
    if peer.id == user.id:
        raise HTTPException(status_code=400, detail="You cannot start a chat with yourself")
    return public_user(peer)


@app.get("/api/users/{user_id}")
def user_by_id(
    user_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict:
    peer = db.get(User, user_id)
    if peer is None:
        raise HTTPException(status_code=404, detail="User not found")
    return public_user(peer)


@app.get("/api/chats")
def list_chats(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    rows = (
        db.query(Message)
        .filter(or_(Message.sender_id == user.id, Message.recipient_id == user.id))
        .order_by(desc(Message.id))
        .limit(300)
        .all()
    )
    latest_by_peer: dict[str, Message] = {}
    for message in rows:
        peer_id = message.recipient_id if message.sender_id == user.id else message.sender_id
        if peer_id not in latest_by_peer:
            latest_by_peer[peer_id] = message
    if not latest_by_peer:
        return {"chats": []}
    peers = db.query(User).filter(User.id.in_(list(latest_by_peer))).all()
    peer_by_id = {peer.id: peer for peer in peers}
    unread_rows = (
        db.query(Message.sender_id, func.count(Message.id))
        .filter(Message.recipient_id == user.id, Message.read_at.is_(None))
        .group_by(Message.sender_id)
        .all()
    )
    unread_by_peer = {sender_id: count for sender_id, count in unread_rows}
    chats = []
    for peer_id, last_message in latest_by_peer.items():
        peer = peer_by_id.get(peer_id)
        if peer is None:
            continue
        chats.append(
            {
                "peer": public_user(peer),
                "last_message_id": last_message.id,
                "last_message_at": iso_utc(last_message.created_at),
                "last_message_sender_id": last_message.sender_id,
                "last_message": message_payload(last_message),
                "unread_count": unread_by_peer.get(peer_id, 0),
            }
        )
    chats.sort(key=lambda item: item["last_message_id"], reverse=True)
    return {"chats": chats}


@app.get("/api/chats/{peer_id}/messages")
def get_messages(
    peer_id: str,
    after_id: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    peer = db.get(User, peer_id)
    if peer is None:
        raise HTTPException(status_code=404, detail="User not found")
    if peer.id == user.id:
        raise HTTPException(status_code=400, detail="Invalid conversation")
    conversation = or_(
        and_(Message.sender_id == user.id, Message.recipient_id == peer.id),
        and_(Message.sender_id == peer.id, Message.recipient_id == user.id),
    )
    query = db.query(Message).filter(conversation)
    if after_id > 0:
        messages = query.filter(Message.id > after_id).order_by(Message.id.asc()).limit(limit).all()
    else:
        messages = query.order_by(desc(Message.id)).limit(limit).all()
        messages.reverse()

    now = utcnow()
    changed = False
    for message in messages:
        if message.recipient_id == user.id and message.delivered_at is None:
            message.delivered_at = now
            changed = True
    if changed:
        db.commit()
        for message in messages:
            db.refresh(message)
    return {"messages": [message_payload(message) for message in messages]}


@app.post("/api/chats/{peer_id}/read")
def mark_read(
    peer_id: str,
    body: ReadBody,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    peer = db.get(User, peer_id)
    if peer is None or peer.id == user.id:
        raise HTTPException(status_code=404, detail="Conversation not found")
    now = utcnow()
    if not body.message_ids:
        return {"ok": True, "updated": 0, "read_at": iso_utc(now)}
    updated = db.query(Message).filter(
        Message.sender_id == peer.id,
        Message.recipient_id == user.id,
        Message.id.in_(body.message_ids),
        Message.read_at.is_(None),
    ).update(
        {Message.read_at: now, Message.delivered_at: func.coalesce(Message.delivered_at, now)},
        synchronize_session=False,
    )
    db.commit()
    return {"ok": True, "updated": updated, "read_at": iso_utc(now)}


@app.get("/api/chats/{peer_id}/receipts")
def get_receipts(
    peer_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    peer = db.get(User, peer_id)
    if peer is None or peer.id == user.id:
        raise HTTPException(status_code=404, detail="Conversation not found")
    messages = (
        db.query(Message)
        .filter(Message.sender_id == user.id, Message.recipient_id == peer.id)
        .order_by(desc(Message.id))
        .limit(100)
        .all()
    )
    messages.reverse()
    return {
        "receipts": [
            {
                "id": message.id,
                "delivered_at": iso_utc(message.delivered_at),
                "read_at": iso_utc(message.read_at),
            }
            for message in messages
        ]
    }


@app.post("/api/messages", status_code=status.HTTP_201_CREATED)
def send_message(
    body: MessageBody,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    if not USERNAME_RE.fullmatch(body.recipient_username):
        raise HTTPException(status_code=422, detail="Invalid recipient username")
    recipient = db.query(User).filter(User.username == body.recipient_username).first()
    if recipient is None:
        raise HTTPException(status_code=404, detail="Recipient not found")
    if recipient.id == user.id:
        raise HTTPException(status_code=400, detail="You cannot send a message to yourself")

    ciphertext = decode_b64(body.ciphertext, "ciphertext")
    nonce = decode_b64(body.nonce, "nonce")
    sender_key = decode_b64(body.key_for_sender, "key_for_sender")
    recipient_key = decode_b64(body.key_for_recipient, "key_for_recipient")
    if not ciphertext or len(ciphertext) > 12000:
        raise HTTPException(status_code=413, detail="Message is too large")
    if len(nonce) != 12:
        raise HTTPException(status_code=422, detail="Nonce must be 12 bytes")
    if not (256 <= len(sender_key) <= 1024 and 256 <= len(recipient_key) <= 1024):
        raise HTTPException(status_code=422, detail="Invalid wrapped message key")

    message = Message(
        sender_id=user.id,
        recipient_id=recipient.id,
        ciphertext=body.ciphertext,
        nonce=body.nonce,
        key_for_sender=body.key_for_sender,
        key_for_recipient=body.key_for_recipient,
    )
    db.add(message)
    db.commit()
    db.refresh(message)
    return message_payload(message)
