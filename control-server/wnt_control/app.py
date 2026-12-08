import hashlib
import secrets
from uuid import UUID

from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .limits import BodyLimitMiddleware, RateLimiter, RateRule, source_identity
from .mfa import Mfa
from .db import Audit, AuthSession, Database, Device, Grant, Report, Server, User, hasher, now
from .schemas import CreateUser, DeviceInput, Login, ReportInput, ReportStatus, ServerInput, SetEnabled, StatusInput

TOKEN_TTL = 3600

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def public_user(u):
    return {"id": u.id, "username": u.username, "role": u.role, "enabled": u.enabled}

def public_server(s):
    return {"id": s.id, "name": s.name, "region": s.region, "endpoint": s.endpoint,
            "port": s.port, "protocol": s.protocol, "enabled": s.enabled}

def public_report(r):
    return {k: getattr(r, k) for k in (
        "id", "user_id", "device_id", "server_id", "app_version", "engine_version",
        "platform", "network", "protocol", "engine", "events", "status", "created_at")}

def create_app(database_url=None, *, rate_limit_key=None, mfa_key=None):
    db = Database(database_url)
    mfa = Mfa(mfa_key)
    limiter = RateLimiter(db, rate_limit_key)
    app = FastAPI(title="WNT Control Server", version="0.3.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db
    app.state.limiter = limiter
    app.state.mfa = mfa
    app.add_middleware(BodyLimitMiddleware, maximum=32768)
    bearer = HTTPBearer(auto_error=False)
    dummy_hash = hasher.hash(secrets.token_urlsafe(32))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, _exc: RequestValidationError):
        # Never echo passwords, tokens, raw diagnostic text, or rejected inputs.
        return JSONResponse(status_code=422, content={"detail": "Invalid request"})

    @app.middleware("http")
    async def no_cache(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def session():
        with db.session() as s:
            yield s

    def unauthorized():
        return HTTPException(401, "Invalid or expired credentials", headers={"WWW-Authenticate": "Bearer"})

    def auth(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), s: Session = Depends(session)):
        if not credentials or not 32 <= len(credentials.credentials) <= 128:
            raise unauthorized()
        token = s.get(AuthSession, digest(credentials.credentials))
        if not token or token.expires_at <= now():
            raise unauthorized()
        user = s.get(User, token.user_id)
        if not user or not user.enabled:
            raise unauthorized()
        return user

    def admin(user: User = Depends(auth)):
        if user.role != "admin" or user.totp_secret is None:
            raise HTTPException(403, "Administrator MFA is required")
        return user

    def audit(s, actor, action, subject):
        s.add(Audit(actor_id=actor.id, action=action, subject_id=subject))

    @app.get("/health")
    def health():
        # Liveness; readiness and dependency health checks are separate future work.
        return {"status": "ok"}

    @app.post("/v1/auth/login")
    def login(data: Login, request: Request, s: Session = Depends(session)):
        limiter.require(
            RateRule("login-global", "all", 120, 60),
            RateRule("login-source", source_identity(request.client.host if request.client else ""), 20, 60),
            RateRule("login-account", data.username.lower(), 8, 60),
        )
        user = s.scalar(select(User).where(User.username == data.username.lower()))
        try:
            valid = hasher.verify(user.password_hash if user else dummy_hash, data.password.get_secret_value())
        except (VerificationError, InvalidHashError):
            valid = False
        if not user or not valid or not user.enabled:
            raise unauthorized()
        if user.role == "admin":
            if user.totp_secret is None:
                raise unauthorized()
            step = mfa.valid_step(user.totp_secret, data.totp_code, user.totp_last_step)
            if step is None:
                raise unauthorized()
            # Atomic compare-and-set: concurrent replay cannot issue two sessions.
            claimed = s.execute(
                update(User).where(
                    User.id == user.id,
                    User.totp_last_step < step,
                    User.totp_secret == user.totp_secret,
                ).values(totp_last_step=step)
            )
            if claimed.rowcount != 1:
                s.rollback()
                raise unauthorized()
        if hasher.check_needs_rehash(user.password_hash):
            user.password_hash = hasher.hash(data.password.get_secret_value())
        token = secrets.token_urlsafe(32)
        s.execute(delete(AuthSession).where(AuthSession.user_id == user.id, AuthSession.expires_at <= now()))
        s.add(AuthSession(token_hash=digest(token), user_id=user.id, expires_at=now() + TOKEN_TTL))
        s.commit()
        return {"access_token": token, "token_type": "bearer", "expires_in": TOKEN_TTL, "user": public_user(user)}

    @app.get("/v1/auth/me")
    def me(user: User = Depends(auth)):
        return public_user(user)

    @app.post("/v1/auth/logout", status_code=204)
    def logout(user: User = Depends(auth), credentials: HTTPAuthorizationCredentials = Depends(bearer), s: Session = Depends(session)):
        s.execute(delete(AuthSession).where(AuthSession.token_hash == digest(credentials.credentials), AuthSession.user_id == user.id))
        s.commit()
        return Response(status_code=204)

    @app.post("/v1/admin/users", status_code=201)
    def create_user(data: CreateUser, actor: User = Depends(admin), s: Session = Depends(session)):
        user = User(username=data.username.lower(), password_hash=hasher.hash(data.password.get_secret_value()), role="user")
        s.add(user)
        try:
            s.flush()
            audit(s, actor, "user.create", user.id)
            s.commit()
        except IntegrityError:
            s.rollback()
            raise HTTPException(409, "Username already exists")
        return public_user(user)

    @app.get("/v1/admin/users")
    def list_users(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), actor: User = Depends(admin), s: Session = Depends(session)):
        return [public_user(u) for u in s.scalars(select(User).order_by(User.id).offset(offset).limit(limit))]

    @app.patch("/v1/admin/users/{user_id}")
    def set_user(user_id: UUID, data: SetEnabled, actor: User = Depends(admin), s: Session = Depends(session)):
        user = s.get(User, str(user_id))
        if not user or user.role != "user":
            raise HTTPException(404, "User not found")
        user.enabled = data.enabled
        if not data.enabled:
            s.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
        audit(s, actor, "user.enable" if data.enabled else "user.disable", user.id)
        s.commit()
        return public_user(user)

    @app.post("/v1/admin/servers", status_code=201)
    def create_server(data: ServerInput, actor: User = Depends(admin), s: Session = Depends(session)):
        server = Server(**data.model_dump(mode="json"))
        s.add(server)
        s.flush()
        audit(s, actor, "server.create", server.id)
        s.commit()
        return public_server(server)

    @app.get("/v1/admin/servers")
    def list_servers(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), actor: User = Depends(admin), s: Session = Depends(session)):
        return [public_server(x) for x in s.scalars(select(Server).order_by(Server.id).offset(offset).limit(limit))]

    @app.patch("/v1/admin/servers/{server_id}")
    def set_server(server_id: UUID, data: SetEnabled, actor: User = Depends(admin), s: Session = Depends(session)):
        server = s.get(Server, str(server_id))
        if not server:
            raise HTTPException(404, "Server not found")
        server.enabled = data.enabled
        audit(s, actor, "server.enable" if data.enabled else "server.disable", server.id)
        s.commit()
        return public_server(server)

    @app.put("/v1/admin/users/{user_id}/servers/{server_id}", status_code=204)
    def grant_server(user_id: UUID, server_id: UUID, actor: User = Depends(admin), s: Session = Depends(session)):
        u, v = str(user_id), str(server_id)
        user = s.get(User, u)
        if not user or user.role != "user" or not s.get(Server, v):
            raise HTTPException(404, "User or server not found")
        if not s.get(Grant, (u, v)):
            s.add(Grant(user_id=u, server_id=v))
            audit(s, actor, "grant.create", v)
            try:
                s.commit()
            except IntegrityError:
                s.rollback()
                if not s.get(Grant, (u, v)):
                    raise
        return Response(status_code=204)

    @app.delete("/v1/admin/users/{user_id}/servers/{server_id}", status_code=204)
    def revoke_server(user_id: UUID, server_id: UUID, actor: User = Depends(admin), s: Session = Depends(session)):
        grant = s.get(Grant, (str(user_id), str(server_id)))
        if grant:
            s.delete(grant)
            audit(s, actor, "grant.delete", str(server_id))
            s.commit()
        return Response(status_code=204)

    @app.get("/v1/servers")
    def catalog(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), user: User = Depends(auth), s: Session = Depends(session)):
        query = select(Server).join(Grant, Grant.server_id == Server.id).where(
            Grant.user_id == user.id, Server.enabled.is_(True)).order_by(Server.id).offset(offset).limit(limit)
        return [public_server(x) for x in s.scalars(query)]

    @app.post("/v1/devices", status_code=201)
    def register_device(data: DeviceInput, user: User = Depends(auth), s: Session = Depends(session)):
        limiter.require(RateRule("device-user", user.id, 10, 86400))
        device = Device(user_id=user.id, platform=data.platform.value)
        s.add(device)
        s.commit()
        return {"id": device.id, "platform": device.platform}

    @app.get("/v1/devices")
    def my_devices(
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
        user: User = Depends(auth),
        s: Session = Depends(session),
    ):
        q = select(Device).where(Device.user_id == user.id).order_by(Device.id).offset(offset).limit(limit)
        return [{"id": d.id, "platform": d.platform, "enabled": d.enabled} for d in s.scalars(q)]

    @app.get("/v1/admin/users/{user_id}/devices")
    def list_user_devices(
        user_id: UUID,
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
        actor: User = Depends(admin),
        s: Session = Depends(session),
    ):
        target = s.get(User, str(user_id))
        if not target or target.role != "user":
            raise HTTPException(404, "User not found")
        q = select(Device).where(Device.user_id == target.id).order_by(Device.id).offset(offset).limit(limit)
        return [{"id": d.id, "platform": d.platform, "enabled": d.enabled} for d in s.scalars(q)]

    @app.post("/v1/admin/users/{user_id}/devices/{device_id}/revoke")
    def revoke_device(
        user_id: UUID,
        device_id: UUID,
        actor: User = Depends(admin),
        s: Session = Depends(session),
    ):
        # API-only revocation. Does not deactivate an already running VPN tunnel.
        device = s.get(Device, str(device_id))
        if not device or device.user_id != str(user_id):
            raise HTTPException(404, "Device not found")
        if device.enabled:
            device.enabled = False
            audit(s, actor, "device.revoke", device.id)
            s.commit()
        return {"id": device.id, "platform": device.platform, "enabled": device.enabled}

    @app.post("/v1/diagnostics", status_code=201)
    def submit_report(data: ReportInput, user: User = Depends(auth), s: Session = Depends(session)):
        limiter.require(RateRule("report-user", user.id, 20, 3600))
        device = s.get(Device, str(data.device_id))
        if not device or device.user_id != user.id or not device.enabled:
            raise HTTPException(404, "Device not found")
        server_id = str(data.server_id) if data.server_id else None
        if server_id and not s.get(Grant, (user.id, server_id)):
            raise HTTPException(404, "Server not found")
        payload = data.model_dump(mode="json", exclude={"consent", "device_id", "server_id"})
        report = Report(user_id=user.id, device_id=device.id, server_id=server_id, platform=device.platform, **payload)
        s.add(report)
        s.commit()
        return {"id": report.id, "status": report.status, "created_at": report.created_at}

    @app.get("/v1/diagnostics")
    def my_reports(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), user: User = Depends(auth), s: Session = Depends(session)):
        q = select(Report).where(Report.user_id == user.id).order_by(Report.created_at.desc(), Report.id).offset(offset).limit(limit)
        return [public_report(r) for r in s.scalars(q)]

    @app.get("/v1/admin/diagnostics")
    def all_reports(status: ReportStatus | None = None, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), actor: User = Depends(admin), s: Session = Depends(session)):
        q = select(Report)
        if status:
            q = q.where(Report.status == status.value)
        q = q.order_by(Report.created_at.desc(), Report.id).offset(offset).limit(limit)
        return [public_report(r) for r in s.scalars(q)]

    @app.patch("/v1/admin/diagnostics/{report_id}")
    def update_report(report_id: UUID, data: StatusInput, actor: User = Depends(admin), s: Session = Depends(session)):
        report = s.get(Report, str(report_id))
        if not report:
            raise HTTPException(404, "Report not found")
        report.status = data.status.value
        audit(s, actor, "report.status", report.id)
        s.commit()
        return public_report(report)

    return app
