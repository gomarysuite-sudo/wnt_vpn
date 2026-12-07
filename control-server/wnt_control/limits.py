"""Shared fixed-window abuse limits and bounded request-body handling."""
import hashlib
import hmac
import ipaddress
import os
import time
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import SQLAlchemyError
from starlette.responses import JSONResponse

from .db import RateBucket


class BodyLimitMiddleware:
    """Reject oversized requests before the API parses JSON or checks passwords.

    Only suitable for this service's small, non-streaming JSON endpoints.
    """
    def __init__(self, app, maximum=32768):
        self.app = app
        self.maximum = maximum

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def reject(status, detail):
            response = JSONResponse(
                {"detail": detail}, status_code=status,
                headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )
            await response(scope, receive, send)

        headers = scope.get("headers", [])
        lengths = [v for k, v in headers if k.lower() == b"content-length"]
        encodings = [v for k, v in headers if k.lower() == b"content-encoding"]
        if encodings and encodings != [b"identity"]:
            return await reject(415, "Encoded request bodies are not supported")
        expected = None
        if lengths:
            value = lengths[0]
            if len(lengths) != 1 or not value.isdigit() or len(value) > 20:
                return await reject(400, "Invalid content length")
            expected = int(value)
            if expected > self.maximum:
                return await reject(413, "Request body too large")

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                return await reject(400, "Invalid request")
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.maximum:
                return await reject(413, "Request body too large")
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        if expected is not None and expected != len(body):
            return await reject(400, "Invalid content length")

        payload = bytes(body)
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


def source_identity(host):
    """Treat IPv4-mapped IPv6 as IPv4; share an IPv6 /64 source quota."""
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        if isinstance(addr, ipaddress.IPv6Address):
            return str(ipaddress.ip_network((addr, 64), strict=False))
        return str(addr)
    except ValueError:
        # Missing or non-IP transport identity shares a conservative bucket.
        return "unknown"


@dataclass(frozen=True)
class RateRule:
    scope: str
    identity: str
    limit: int
    seconds: int


class RateLimiter:
    """Database-backed, atomic counters shared by all application workers."""

    def __init__(self, db, secret=None, *, clock=time.time):
        if secret is None:
            try:
                raw = os.environ["WNT_RATE_LIMIT_KEY"]
                secret = bytes.fromhex(raw)
            except (KeyError, ValueError):
                raise ValueError("Set WNT_RATE_LIMIT_KEY to 32 random bytes in hex") from None
        if not isinstance(secret, bytes) or len(secret) != 32:
            raise ValueError("Rate-limit key must contain 32 bytes")
        self.db = db
        self.secret = secret
        self.clock = clock
        dialect = db.engine.dialect.name
        if dialect == "postgresql":
            self.insert = pg_insert
        elif dialect == "sqlite":
            self.insert = sqlite_insert
        else:
            raise ValueError("Rate limiting requires PostgreSQL or SQLite")

    def require(self, *rules):
        timestamp = int(self.clock())
        retry = None
        try:
            # Separate transaction: a later auth failure cannot roll back
            # attempt counters. Global budget is checked first.
            with self.db.session.begin() as s:
                for rule in rules:
                    expires = ((timestamp // rule.seconds) + 1) * rule.seconds
                    material = f"{rule.scope}\0{rule.identity}\0{expires}".encode()
                    key = hmac.new(self.secret, material, hashlib.sha256).hexdigest()
                    table = RateBucket.__table__
                    statement = self.insert(table).values(key=key, expires_at=expires, count=1)
                    statement = statement.on_conflict_do_update(
                        index_elements=[table.c.key],
                        set_={"count": table.c.count + 1},
                        where=table.c.count < rule.limit,
                    ).returning(table.c.count)
                    if s.execute(statement).scalar_one_or_none() is None:
                        retry = max(1, expires - timestamp)
                        break
        except SQLAlchemyError:
            raise HTTPException(
                503, "Request protection temporarily unavailable",
                headers={"Retry-After": "5"},
            ) from None
        if retry is not None:
            raise HTTPException(429, "Too many requests", headers={"Retry-After": str(retry)})
