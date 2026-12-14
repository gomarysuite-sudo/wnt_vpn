import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from wnt_control.app import create_app
from cryptography.fernet import Fernet
import pyotp
from wnt_control.mfa import enroll_admin
from wnt_control.db import AuthSession, Base, User, bootstrap_admin, now

PASSWORD = "development-password-only"

@pytest.fixture
def env(tmp_path):
    url = os.getenv("WNT_TEST_DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    app = create_app(url, rate_limit_key=b"T" * 32, mfa_key=Fernet.generate_key())
    db = app.state.db
    db.initialize()
    bootstrap_admin(db, "master", PASSWORD)
    app.state.test_epoch = 2100000000
    app.state.mfa.clock = lambda: app.state.test_epoch
    app.state.test_totp_secret = pyotp.random_base32()
    enroll_admin(db, app.state.mfa, "master", PASSWORD,
                 pyotp.TOTP(app.state.test_totp_secret).at(app.state.test_epoch),
                 secret=app.state.test_totp_secret)
    app.state.test_epoch += 30
    with TestClient(app) as c:
        yield c, db
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()

def login(c, username="master", password=PASSWORD):
    payload = {"username": username, "password": password}
    if username.lower() == "master":
        payload["totp_code"] = pyotp.TOTP(c.app.state.test_totp_secret).at(c.app.state.test_epoch)
        c.app.state.test_epoch += 30
    r = c.post("/v1/auth/login", json=payload)
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}

def add_user(c, a, name):
    r = c.post("/v1/admin/users", headers=a, json={"username": name, "password": PASSWORD})
    assert r.status_code == 201, r.text
    return r.json()["id"], login(c, name)

def add_server(c, a, name="Germany 01"):
    r = c.post("/v1/admin/servers", headers=a, json={
        "name": name, "region": "DE", "endpoint": "203.0.113.10", "port": 51820, "protocol": "amneziawg"})
    assert r.status_code == 201, r.text
    return r.json()["id"]

def test_authentication_and_hashing(env):
    c, db = env
    assert c.get("/v1/servers").status_code == 401
    assert c.post("/v1/auth/login", json={"username": "master", "password": "wrong"}).status_code == 401
    a = login(c)
    assert c.get("/v1/auth/me", headers=a).json()["role"] == "admin"
    with db.session() as s:
        u = s.scalar(select(User))
        assert u.password_hash.startswith("$argon2id$")
        assert PASSWORD not in u.password_hash
        token = s.scalar(select(AuthSession))
        assert token.token_hash != a["Authorization"].split()[1]
    assert c.post("/v1/auth/logout", headers=a).status_code == 204
    assert c.get("/v1/auth/me", headers=a).status_code == 401

def test_expired_session(env):
    c, db = env
    a = login(c)
    with db.session.begin() as s:
        s.scalar(select(AuthSession)).expires_at = now() - 1
    assert c.get("/v1/auth/me", headers=a).status_code == 401

def test_rbac_catalog_and_revocation(env):
    c, _ = env
    a = login(c)
    u, h = add_user(c, a, "alice")
    v, other = add_user(c, a, "bob")
    s1 = add_server(c, a)
    s2 = add_server(c, a, "Finland 01")
    assert c.get("/v1/admin/servers", headers=h).status_code == 403
    assert c.post("/v1/admin/users", headers=h, json={"username": "attack", "password": PASSWORD}).status_code == 403
    assert c.get("/v1/servers", headers=h).json() == []
    path = f"/v1/admin/users/{u}/servers/{s1}"
    assert c.put(path, headers=a).status_code == 204
    assert c.put(path, headers=a).status_code == 204
    assert [s["id"] for s in c.get("/v1/servers", headers=h).json()] == [s1]
    assert c.get("/v1/servers", headers=other).json() == []
    assert c.patch(f"/v1/admin/servers/{s1}", headers=a, json={"enabled": False}).status_code == 200
    assert c.get("/v1/servers", headers=h).json() == []
    assert c.patch(f"/v1/admin/servers/{s1}", headers=a, json={"enabled": True}).status_code == 200
    assert c.delete(path, headers=a).status_code == 204
    assert c.get("/v1/servers", headers=h).json() == []
    assert s1 != s2 and u != v

def test_disable_revokes_all_sessions(env):
    c, _ = env
    a = login(c)
    u, h = add_user(c, a, "alice")
    h2 = login(c, "alice")
    assert c.patch(f"/v1/admin/users/{u}", headers=a, json={"enabled": False}).status_code == 200
    for headers in [h, h2]:
        assert c.get("/v1/auth/me", headers=headers).status_code == 401
    assert c.post("/v1/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 401
    assert c.patch(f"/v1/admin/users/{u}", headers=a, json={"enabled": True}).status_code == 200
    assert c.get("/v1/auth/me", headers=h).status_code == 401

def test_report_consent_and_privacy(env):
    c, _ = env
    a = login(c)
    u, h = add_user(c, a, "alice")
    _, other = add_user(c, a, "bob")
    device = c.post("/v1/devices", headers=h, json={"platform": "android"}).json()["id"]
    payload = {"consent": True, "device_id": device, "app_version": "0.1.0", "engine_version": "1.2.3",
               "engine": "amnezia", "protocol": "vless", "network": "wifi",
               "events": [{"code": "WNT-1003", "elapsed_ms": 4000}]}
    assert c.post("/v1/diagnostics", headers=other, json=payload).status_code == 404
    assert c.post("/v1/diagnostics", headers=h, json={**payload, "consent": False}).status_code == 422
    secret = "PRIVATE-KEY-SHOULD-NEVER-BE-RETURNED"
    rejected = c.post("/v1/diagnostics", headers=h, json={**payload, "raw_log": secret})
    assert rejected.status_code == 422 and secret not in rejected.text
    rejected = c.post("/v1/diagnostics", headers=h, json={**payload, "events": [{"code": secret, "elapsed_ms": 10}]})
    assert rejected.status_code == 422 and secret not in rejected.text
    s = add_server(c, a)
    assert c.post("/v1/diagnostics", headers=h, json={**payload, "server_id": s}).status_code == 404
    assert c.put(f"/v1/admin/users/{u}/servers/{s}", headers=a).status_code == 204
    r = c.post("/v1/diagnostics", headers=h, json={**payload, "server_id": s})
    assert r.status_code == 201, r.text
    report_id = r.json()["id"]
    assert c.get("/v1/admin/diagnostics", headers=h).status_code == 403
    assert c.get("/v1/diagnostics", headers=other).json() == []
    records = c.get("/v1/admin/diagnostics", headers=a).json()
    assert len(records) == 1 and records[0]["events"] == payload["events"]
    assert c.patch(f"/v1/admin/diagnostics/{report_id}", headers=a, json={"status": "resolved"}).status_code == 200
    assert c.get("/v1/diagnostics", headers=h).json()[0]["status"] == "resolved"

def test_no_admin_injection_or_config_secrets(env):
    c, _ = env
    a = login(c)
    assert c.post("/v1/admin/users", headers=a, json={"username": "alice", "password": PASSWORD, "role": "admin"}).status_code == 422
    assert c.post("/v1/admin/servers", headers=a, json={"name":"bad", "region":"DE","endpoint":"https://host/path","port":443,"protocol":"vless"}).status_code == 422
    assert c.post("/v1/admin/servers", headers=a, json={"name":"bad", "region":"DE","endpoint":"host","port":443,"protocol":"vless","ssh_password":"secret"}).status_code == 422


def test_login_rate_limit_persisted_and_case_normalized(env):
    from wnt_control.limits import RateLimiter, RateRule
    from wnt_control.db import RateBucket
    from fastapi import HTTPException
    c, db = env
    c.app.state.limiter.clock = lambda: 1700000010
    for i in range(8):
        r = c.post("/v1/auth/login", json={"username": "MASTER" if i % 2 else "master", "password": "wrong"})
        assert r.status_code == 401
    r = c.post("/v1/auth/login", json={"username": "master", "password": PASSWORD},
               headers={"X-Forwarded-For": "203.0.113.42"})
    assert r.status_code == 429
    assert 1 <= int(r.headers["Retry-After"]) <= 60
    with db.session() as s:
        rows = list(s.scalars(select(RateBucket)))
        assert len(rows) == 3
        assert all(len(row.key) == 64 and "master" not in row.key for row in rows)
    other = RateLimiter(db, b"T" * 32, clock=lambda: 1700000010)
    with pytest.raises(HTTPException) as exc:
        other.require(RateRule("login-account", "master", 8, 60))
    assert exc.value.status_code == 429
    c.app.state.limiter.clock = lambda: 1700000070
    login(c)


def test_quota_storage_failure_is_closed(env):
    from fastapi import HTTPException
    from wnt_control.db import RateBucket
    from wnt_control.limits import RateRule
    c, db = env
    RateBucket.__table__.drop(db.engine)
    with pytest.raises(HTTPException) as exc:
        c.app.state.limiter.require(RateRule("test", "one", 1, 60))
    assert exc.value.status_code == 503
    assert c.post("/v1/auth/login", json={"username": "master", "password": PASSWORD}).status_code == 503


def test_device_quota_per_account(env):
    c, _ = env
    c.app.state.limiter.clock = lambda: 1700000010
    a = login(c)
    _, alice = add_user(c, a, "alice")
    _, bob = add_user(c, a, "bob")
    for _ in range(10):
        assert c.post("/v1/devices", headers=alice, json={"platform": "android"}).status_code == 201
    assert c.post("/v1/devices", headers=alice, json={"platform": "android"}).status_code == 429
    assert c.post("/v1/devices", headers=bob, json={"platform": "android"}).status_code == 201


def test_report_quota_per_account(env):
    c, _ = env
    c.app.state.limiter.clock = lambda: 1700000010
    a = login(c)
    _, h = add_user(c, a, "alice")
    device = c.post("/v1/devices", headers=h, json={"platform": "android"}).json()["id"]
    payload = {"consent": True, "device_id": device, "app_version": "0.2.0", "engine_version": "1.2.3",
               "engine": "amnezia", "protocol": "wireguard", "network": "wifi",
               "events": [{"code": "WNT-1003", "elapsed_ms": 4000}]}
    for _ in range(20):
        assert c.post("/v1/diagnostics", headers=h, json=payload).status_code == 201
    assert c.post("/v1/diagnostics", headers=h, json=payload).status_code == 429
    assert len(c.get("/v1/diagnostics", headers=h).json()) == 20


def test_source_normalization():
    from wnt_control.limits import source_identity
    assert source_identity("::ffff:192.0.2.1") == "192.0.2.1"
    assert source_identity("2001:db8:1:2::1") == source_identity("2001:db8:1:2::2")
    assert source_identity("2001:db8:1:2::1") != source_identity("2001:db8:1:3::1")
    assert source_identity("invalid") == "unknown"


@pytest.mark.parametrize("headers,chunks,status", [
    ([(b"content-length", b"9")], [b"1234"], 413),
    ([], [b"12345", b"6789"], 413),
    ([(b"content-length", b"4")], [b"12345"], 400),
    ([(b"content-length", b"4"), (b"content-length", b"4")], [b"1234"], 400),
    ([(b"content-encoding", b"gzip")], [b"1234"], 415),
    ([(b"content-length", b"8")], [b"1234", b"5678"], 200),
])
def test_body_limit_asgi(headers, chunks, status):
    import asyncio
    from starlette.responses import JSONResponse
    from wnt_control.limits import BodyLimitMiddleware
    calls = []
    sent = []
    messages = iter([{"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1}
                     for i, chunk in enumerate(chunks)])
    async def receive():
        return next(messages)
    async def send(message):
        sent.append(message)
    async def downstream(scope, receive, send):
        calls.append(await receive())
        await JSONResponse({"ok": True})(scope, receive, send)
    middleware = BodyLimitMiddleware(downstream, maximum=8)
    asyncio.run(middleware({"type": "http", "headers": headers}, receive, send))
    assert sent[0]["status"] == status
    if status == 200:
        assert calls == [{"type": "http.request", "body": b"12345678", "more_body": False}]
    else:
        assert calls == []


def test_oversize_login_rejected_before_hashing(env):
    c, db = env
    from wnt_control.db import RateBucket
    r = c.post("/v1/auth/login", content=b"x" * 32769)
    assert r.status_code == 413
    assert r.headers["Cache-Control"] == "no-store"
    with db.session() as s:
        assert list(s.scalars(select(RateBucket))) == []


def test_admin_mfa_mandatory_and_replay(env):
    c, db = env
    assert c.post("/v1/auth/login", json={"username": "master", "password": PASSWORD}).status_code == 401
    epoch = c.app.state.test_epoch
    code = pyotp.TOTP(c.app.state.test_totp_secret).at(epoch)
    payload = {"username": "master", "password": PASSWORD, "totp_code": code}
    ok = c.post("/v1/auth/login", json=payload)
    assert ok.status_code == 200
    assert c.post("/v1/auth/login", json=payload).status_code == 401
    assert "totp_secret" not in str(ok.json())
    with db.session() as s:
        admin = s.scalar(select(User).where(User.role == "admin"))
        assert c.app.state.test_totp_secret not in admin.totp_secret
        assert admin.totp_last_step == epoch // 30

def test_unenrolled_admin_fails_closed(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'unenrolled.db'}", rate_limit_key=b"T" * 32, mfa_key=Fernet.generate_key())
    db = app.state.db
    db.initialize()
    bootstrap_admin(db, "master", PASSWORD)
    with TestClient(app) as c:
        assert c.post("/v1/auth/login", json={
            "username": "master", "password": PASSWORD, "totp_code": pyotp.TOTP(pyotp.random_base32()).now(),
        }).status_code == 401
    db.engine.dispose()

def test_enrollment_rejects_bad_password_and_bad_code(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'mfaenroll.db'}", rate_limit_key=b"T" * 32, mfa_key=Fernet.generate_key())
    db = app.state.db
    db.initialize()
    bootstrap_admin(db, "master", PASSWORD)
    secret = pyotp.random_base32()
    good = pyotp.TOTP(secret).now()
    with pytest.raises(ValueError):
        enroll_admin(db, app.state.mfa, "master", "wrong", good, secret=secret)
    with pytest.raises(ValueError):
        enroll_admin(db, app.state.mfa, "master", PASSWORD, "not-valid", secret=secret)
    enroll_admin(db, app.state.mfa, "master", PASSWORD, good, secret=secret)
    with pytest.raises(ValueError):
        enroll_admin(db, app.state.mfa, "master", PASSWORD, good, secret=secret)
    db.engine.dispose()

def test_device_listing_and_api_revocation(env):
    c, _ = env
    admin = login(c)
    alice_id, alice = add_user(c, admin, "alice")
    bob_id, bob = add_user(c, admin, "bob")
    a1 = c.post("/v1/devices", headers=alice, json={"platform": "android"}).json()["id"]
    b1 = c.post("/v1/devices", headers=bob, json={"platform": "windows"}).json()["id"]
    assert c.get("/v1/devices", headers=alice).json() == [
        {"id": a1, "platform": "android", "enabled": True}
    ]
    assert c.get("/v1/devices", headers=bob).json()[0]["id"] == b1
    assert c.get(f"/v1/admin/users/{alice_id}/devices", headers=alice).status_code == 403
    listed = c.get(f"/v1/admin/users/{alice_id}/devices", headers=admin)
    assert listed.status_code == 200 and listed.json()[0]["id"] == a1
    path = f"/v1/admin/users/{alice_id}/devices/{a1}/revoke"
    assert c.post(path, headers=bob).status_code == 403
    assert c.post(f"/v1/admin/users/{bob_id}/devices/{a1}/revoke", headers=admin).status_code == 404
    assert c.post(path, headers=admin).json()["enabled"] is False
    assert c.post(path, headers=admin).json()["enabled"] is False  # idempotent
    assert c.get("/v1/devices", headers=alice).json()[0]["enabled"] is False
    assert c.get("/v1/devices", headers=bob).json()[0]["enabled"] is True
    payload = {"consent": True, "device_id": a1, "app_version": "0.3.0", "engine_version": "1.2.3",
               "engine": "amnezia", "protocol": "wireguard", "network": "wifi",
               "events": [{"code": "WNT-1003", "elapsed_ms": 4000}]}
    assert c.post("/v1/diagnostics", headers=alice, json=payload).status_code == 404
    # The current API token is USER scoped, not bound to this device: do not claim tunnel key revocation.
    assert c.get("/v1/auth/me", headers=alice).status_code == 200


def _test_public_key(number):
    import base64
    return base64.b64encode(bytes([number]) * 32).decode("ascii")


def test_peer_intent_is_queued_not_applied(env):
    c, _ = env
    master = login(c)
    alice_id, alice = add_user(c, master, "alice")
    _, bob = add_user(c, master, "bob")
    awg = add_server(c, master)
    other_server = add_server(c, master, "WG 02")
    device = c.post("/v1/devices", headers=alice, json={"platform": "windows"}).json()["id"]
    bob_device = c.post("/v1/devices", headers=bob, json={"platform": "android"}).json()["id"]
    path = f"/v1/devices/{device}/peers/{awg}"
    pubkey = _test_public_key(19)
    assert c.post(path, headers=alice, json={"public_key": pubkey}).status_code == 404
    assert c.put(f"/v1/admin/users/{alice_id}/servers/{awg}", headers=master).status_code == 204
    assert c.post(path, headers=bob, json={"public_key": pubkey}).status_code == 404
    assert c.post(f"/v1/devices/{bob_device}/peers/{awg}", headers=bob, json={"public_key": pubkey}).status_code == 404
    assert c.post(path, headers=alice, json={"public_key": "not-a-public-key"}).status_code == 422
    assert c.post(path, headers=alice, json={"public_key": _test_public_key(0)}).status_code == 422
    created = c.post(path, headers=alice, json={"public_key": pubkey})
    assert created.status_code == 202, created.text
    assert created.json()["desired_action"] == "add"
    assert created.json()["applied"] is False
    assert created.json()["revision"] == 1
    repeat = c.post(path, headers=alice, json={"public_key": pubkey})
    assert repeat.status_code == 202 and repeat.json()["id"] == created.json()["id"]
    assert c.post(path, headers=alice, json={"public_key": _test_public_key(20)}).status_code == 409
    assert c.get("/v1/admin/peer-intents", headers=alice).status_code == 403
    listed = c.get("/v1/admin/peer-intents", headers=master).json()
    assert len(listed) == 1 and listed[0]["public_key"] == pubkey
    revoke_path = f"/v1/admin/users/{alice_id}/devices/{device}/revoke"
    revoked = c.post(revoke_path, headers=master)
    assert revoked.status_code == 200 and revoked.json()["vpn_revocation"] == "pending_agent"
    intent = c.get("/v1/admin/peer-intents", headers=master).json()[0]
    assert intent["desired_action"] == "remove" and intent["revision"] == 2 and intent["applied"] is False
    assert c.post(revoke_path, headers=master).status_code == 200
    assert c.get("/v1/admin/peer-intents", headers=master).json()[0]["revision"] == 2
    assert c.post(path, headers=alice, json={"public_key": pubkey}).status_code == 404
    assert other_server != awg


def test_grant_and_user_revocations_queue_peer_removal(env):
    c, _ = env
    master = login(c)
    alice_id, alice = add_user(c, master, "alice")
    server = add_server(c, master)
    assert c.put(f"/v1/admin/users/{alice_id}/servers/{server}", headers=master).status_code == 204
    d1 = c.post("/v1/devices", headers=alice, json={"platform": "windows"}).json()["id"]
    d2 = c.post("/v1/devices", headers=alice, json={"platform": "android"}).json()["id"]
    for i, d in enumerate((d1, d2), 1):
        assert c.post(f"/v1/devices/{d}/peers/{server}", headers=alice,
                      json={"public_key": _test_public_key(i)}).status_code == 202
    assert c.delete(f"/v1/admin/users/{alice_id}/servers/{server}", headers=master).status_code == 204
    intents = c.get("/v1/admin/peer-intents", headers=master).json()
    assert len(intents) == 2
    assert all(x["desired_action"] == "remove" and x["revision"] == 2 for x in intents)
    assert c.put(f"/v1/admin/users/{alice_id}/servers/{server}", headers=master).status_code == 204
    assert c.post(f"/v1/devices/{d1}/peers/{server}", headers=alice,
                  json={"public_key": _test_public_key(1)}).status_code == 409
    assert c.patch(f"/v1/admin/users/{alice_id}", headers=master,
                   json={"enabled": False}).status_code == 200


def test_server_disable_queue_is_persistent(env):
    c, _ = env
    master = login(c)
    alice_id, alice = add_user(c, master, "alice")
    server = add_server(c, master)
    c.put(f"/v1/admin/users/{alice_id}/servers/{server}", headers=master)
    device = c.post("/v1/devices", headers=alice, json={"platform": "android"}).json()["id"]
    c.post(f"/v1/devices/{device}/peers/{server}", headers=alice,
           json={"public_key": _test_public_key(33)})
    assert c.patch(f"/v1/admin/servers/{server}", headers=master,
                   json={"enabled": False}).status_code == 200
    intent = c.get("/v1/admin/peer-intents", headers=master).json()[0]
    assert intent["desired_action"] == "remove" and intent["applied"] is False


def test_admin_user_server_grant_inventory_is_scoped(env):
    from uuid import uuid4

    c, _ = env
    a = login(c)
    alice, alice_headers = add_user(c, a, "alice")
    bob, bob_headers = add_user(c, a, "bob")
    first = add_server(c, a, "First")
    second = add_server(c, a, "Second")
    alice_path = f"/v1/admin/users/{alice}/servers"
    bob_path = f"/v1/admin/users/{bob}/servers"
    assert c.get(alice_path).status_code == 401
    assert c.get(alice_path, headers=alice_headers).status_code == 403
    assert c.get(alice_path, headers=bob_headers).status_code == 403
    assert c.get(f"/v1/admin/users/{uuid4()}/servers", headers=a).status_code == 404
    admin_id = c.get("/v1/auth/me", headers=a).json()["id"]
    assert c.get(f"/v1/admin/users/{admin_id}/servers", headers=a).status_code == 404
    assert c.put(f"{alice_path}/{first}", headers=a).status_code == 204
    assert c.put(f"{bob_path}/{second}", headers=a).status_code == 204
    assert c.patch(f"/v1/admin/servers/{first}", headers=a, json={"enabled": False}).status_code == 200
    rows = c.get(alice_path, headers=a).json()
    assert {row["id"]: row["granted"] for row in rows} == {first: True, second: False}
    assert next(row for row in rows if row["id"] == first)["enabled"] is False
    assert {row["id"]: row["granted"] for row in c.get(bob_path, headers=a).json()} == {
        first: False, second: True}
    assert c.get(alice_path + "?limit=1&offset=0", headers=a).json() == rows[:1]
    assert c.get(alice_path + "?limit=1&offset=1", headers=a).json() == rows[1:]
    assert c.get(alice_path + "?limit=101", headers=a).status_code == 422
    assert c.delete(f"{alice_path}/{first}", headers=a).status_code == 204
    assert all(not row["granted"] for row in c.get(alice_path, headers=a).json())
    assert c.get(bob_path, headers=a).json() == [
        {**row, "granted": row["id"] == second} for row in rows]


def test_revocation_inventory_pending_and_permissions(env):
    c, _ = env
    master = login(c)
    user, alice = add_user(c, master, "alice")
    server = add_server(c, master)
    assert c.put(f"/v1/admin/users/{user}/servers/{server}", headers=master).status_code == 204
    device = c.post("/v1/devices", headers=alice, json={"platform": "windows"}).json()["id"]
    created = c.post(f"/v1/devices/{device}/peers/{server}", headers=alice,
                     json={"public_key": _test_public_key(1)})
    assert created.status_code == 202
    path = "/v1/admin/revocations"
    assert c.get(path).status_code == 401
    assert c.get(path, headers=alice).status_code == 403
    assert c.get(path, headers=master).json() == []
    assert c.post(f"/v1/admin/users/{user}/devices/{device}/revoke",
                  headers=master).status_code == 200
    assert c.get(path, headers=master).json() == [{
        "intent_id": created.json()["id"], "user_id": user, "device_id": device,
        "server_id": server, "revision": 2, "status": "pending_agent",
        "result_status": None, "observed_at": None, "imported_at": None}]
    assert c.get(path + "?limit=1&offset=1", headers=master).json() == []
    assert c.get(path + "?limit=101", headers=master).status_code == 422


@pytest.fixture
def local_controller(env):
    """Serve the real test application over a reserved loopback socket."""
    import socket
    import threading
    import time
    import uvicorn

    c, db = env
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(
            c.app, log_level="error", access_log=False, lifespan="off",
            proxy_headers=False, timeout_graceful_shutdown=3))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]},
                                  daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started and worker.is_alive(), "Loopback controller did not start"
            yield f"http://127.0.0.1:{port}", c.app, db
        finally:
            server.should_exit = True
            worker.join(timeout=10)
            assert not worker.is_alive(), "Loopback controller did not stop"


def test_master_real_controller_workflow(local_controller, monkeypatch, tmp_path):
    from pathlib import Path
    import subprocess
    import httpx
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from wnt_agent.core import LocalInterface, VerifiedRemoval, apply_removal
    from wnt_agent.receipt import sign_live_removal_receipt
    from wnt_control.node_identity import enroll_node_identity, import_with_pinned_identity

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "master-client"))
    from wnt_master.api import ApiError, MasterApi

    origin, app, db = local_controller
    master = MasterApi(origin, allow_local_http=True)
    code = pyotp.TOTP(app.state.test_totp_secret).at(app.state.test_epoch)
    master.login("master", PASSWORD, code)
    app.state.test_epoch += 30
    try:
        user = master.create_user("Alice", PASSWORD, confirmed=True)
        user_id = user["id"]
        assert user in master.users()[0]
        server = master.create_server("Integration lab", "DE", "192.0.2.10", 51820,
                                      "wireguard", confirmed=True)
        server_id = server["id"]
        assert server in master.servers()[0]
        assert not master.user_server_access(user_id)[0][0]["granted"]
        master.set_user_server_access(user_id, server_id, True, confirmed=True)
        assert master.user_server_access(user_id)[0][0]["granted"]

        with httpx.Client(base_url=origin, trust_env=False, timeout=8) as client:
            response = client.post("/v1/auth/login",
                                   json={"username": "alice", "password": PASSWORD})
            assert response.status_code == 200
            client.headers["Authorization"] = "Bearer " + response.json()["access_token"]
            assert client.get("/v1/servers").json() == [server]
            device = client.post("/v1/devices", json={"platform": "windows"})
            assert device.status_code == 201
            device_id = device.json()["id"]
            assert master.devices(user_id)[0][0]["id"] == device_id
            peer = client.post(f"/v1/devices/{device_id}/peers/{server_id}",
                               json={"public_key": _test_public_key(7)})
            assert peer.status_code == 202
            report = client.post("/v1/diagnostics", json={
                "consent": True, "device_id": device_id, "server_id": server_id,
                "app_version": "1.0", "engine_version": "1.2.3",
                "engine": "amnezia", "protocol": "wireguard", "network": "wifi",
                "events": [{"code": "WNT-1005", "elapsed_ms": 1500}]})
            assert report.status_code == 201
            report_id = report.json()["id"]
            assert master.diagnostics(status="new")[0][0]["id"] == report_id
            assert master.set_report_status(report_id, "investigating",
                                            confirmed=True)["status"] == "investigating"
            assert client.get("/v1/diagnostics").json()[0]["status"] == "investigating"
            assert master.revocations() == ([], False)
            assert master.revoke(user_id, device_id, confirmed=True)["vpn_revocation"] == "pending_agent"
            removal = master.revocations()[0][0]
            assert removal["intent_id"] == peer.json()["id"]
            assert removal["revision"] == 2 and removal["status"] == "pending_agent"

            # Disposable node identity and simulated interface, with the actual
            # agent removal, signing and pinned-receipt import implementations.
            signing = Ed25519PrivateKey.generate()
            private_pem = signing.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            public_pem = signing.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            enroll_node_identity(db, server_id, public_pem)
            timestamp = now()
            job = VerifiedRemoval(removal["intent_id"], server_id, removal["revision"],
                                  _test_public_key(7), timestamp + 100)
            peers = {job.public_key}

            def simulated_wg(args, **kwargs):
                assert kwargs["shell"] is False
                if args[1] == "show":
                    return subprocess.CompletedProcess(args, 0, stdout="\n".join(sorted(peers)))
                assert args == ["/usr/bin/wg", "set", "wgtest", "peer", job.public_key, "remove"]
                peers.discard(job.public_key)
                return subprocess.CompletedProcess(args, 0, stdout="")

            result = apply_removal(job, {server_id: LocalInterface("wgtest", "/usr/bin/wg")},
                                   tmp_path / "integration-agent.db", execute=True,
                                   runner=simulated_wg, now=timestamp)
            assert result["status"] == "removed_from_live_interface" and not peers
            receipt = sign_live_removal_receipt(job, result, private_pem, now=timestamp)
            import_with_pinned_identity(db, receipt, server_id, now=timestamp)
            observed = master.revocations()[0][0]
            assert observed == {**removal, "status": "live_removal_observed_only",
                                "result_status": "removed_from_live_interface",
                                "observed_at": timestamp, "imported_at": timestamp}

            assert master.set_user_enabled(user_id, False, confirmed=True)["enabled"] is False
            assert client.get("/v1/auth/me").status_code == 401
    finally:
        master.logout()
    with pytest.raises(ApiError, match="login required"):
        master.users()


def test_separate_user_client_against_controller(local_controller, monkeypatch):
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(root / "master-client"))
    monkeypatch.syspath_prepend(str(root / "user-client"))
    from wnt_master.api import MasterApi
    from wnt_user.api import UserApi, ApiError
    from wnt_user.diagnostics import prepare_preview, submit_preview

    origin, app, _ = local_controller
    master = MasterApi(origin, allow_local_http=True)
    master.login("master", PASSWORD,
                 pyotp.TOTP(app.state.test_totp_secret).at(app.state.test_epoch))
    app.state.test_epoch += 30
    user = UserApi(origin, allow_local_http=True)
    try:
        account = master.create_user("Alice", PASSWORD, confirmed=True)
        other = master.create_user("Bob", PASSWORD, confirmed=True)
        allowed = master.create_server("Allowed", "DE", "192.0.2.11", 51820,
                                       "wireguard", confirmed=True)
        denied = master.create_server("Other", "DE", "192.0.2.12", 51820,
                                      "wireguard", confirmed=True)
        master.set_user_server_access(account["id"], allowed["id"], True, confirmed=True)
        master.set_user_server_access(other["id"], denied["id"], True, confirmed=True)
        assert user.login("Alice", PASSWORD) == {"id": account["id"], "username": "alice"}
        assert user.servers() == ([allowed], False)
        assert user.devices() == ([], False)
        with pytest.raises(ApiError):
            user.register_device("windows")
        device = user.register_device("windows", confirmed=True)
        assert user.devices() == ([{**device, "enabled": True}], False)
        diagnostic = {"device_id": device["id"], "server_id": allowed["id"],
                      "app_version": "1.0", "engine_version": "1.2",
                      "engine": "amnezia", "protocol": "wireguard",
                      "network": "unknown", "events": [{"code": "WNT-1001",
                                                        "elapsed_ms": 100}]}
        preview = prepare_preview(user, diagnostic)
        assert master.diagnostics() == ([], False)
        with pytest.raises(ApiError):
            submit_preview(user, preview, reviewed_sha256=preview.sha256,
                           confirmed=True)
        assert master.diagnostics() == ([], False)
        report = submit_preview(user, preview, reviewed_sha256=preview.sha256,
                                confirmed=True, allow_direct_transport=True)
        rows, more = master.diagnostics()
        assert not more and len(rows) == 1
        assert rows[0]["id"] == report["id"]
        assert rows[0]["user_id"] == account["id"]
        assert rows[0]["events"] == diagnostic["events"]
        denied_preview = prepare_preview(user, {**diagnostic, "server_id": denied["id"]})
        with pytest.raises(ApiError, match="404"):
            submit_preview(user, denied_preview, reviewed_sha256=denied_preview.sha256,
                           confirmed=True, allow_direct_transport=True)
        assert len(master.diagnostics()[0]) == 1
        key = _test_public_key(11)
        with pytest.raises(ApiError, match="404"):
            user.request_peer_registration(device["id"], denied["id"], key, confirmed=True)
        registration = user.request_peer_registration(
            device["id"], allowed["id"], key, confirmed=True)
        assert registration["state"] == "pending_provisioning"
        assert registration["device_id"] == device["id"]
        assert registration["server_id"] == allowed["id"]
        assert user.request_peer_registration(
            device["id"], allowed["id"], key, confirmed=True) == registration
        with pytest.raises(ApiError, match="409"):
            user.request_peer_registration(device["id"], allowed["id"],
                                           _test_public_key(12), confirmed=True)
        master.set_user_server_access(account["id"], allowed["id"], False, confirmed=True)
        assert master.revocations()[0][0]["intent_id"] == registration["id"]
        assert master.revocations()[0][0]["status"] == "pending_agent"
        with pytest.raises(ApiError, match="404"):
            user.request_peer_registration(device["id"], allowed["id"], key, confirmed=True)
        assert user.servers() == ([], False)
        master.set_user_enabled(account["id"], False, confirmed=True)
        with pytest.raises(ApiError):
            user.servers()
        with pytest.raises(ApiError, match="login required"):
            user.devices()
    finally:
        user.logout()
        master.logout()


def test_lab_add_issuer_checks_live_controller_intent(env, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from wnt_agent.lab_provision import verify_add
    from wnt_control.lab_provision import issue_lab_add, LabIssuanceError

    c, db = env
    admin = login(c)
    alice, alice_headers = add_user(c, admin, "alice")
    bob, bob_headers = add_user(c, admin, "bob")
    server = c.post("/v1/admin/servers", headers=admin, json={
        "name": "Disposable Lab", "region": "LAB", "endpoint": "192.0.2.1",
        "port": 51820, "protocol": "wireguard",
    })
    assert server.status_code == 201
    server_id = server.json()["id"]
    grant = f"/v1/admin/users/{alice}/servers/{server_id}"
    assert c.put(grant, headers=admin).status_code == 204
    device = c.post("/v1/devices", headers=alice_headers, json={"platform": "windows"})
    assert device.status_code == 201
    device_id = device.json()["id"]
    registration = c.post(f"/v1/devices/{device_id}/peers/{server_id}",
                          headers=alice_headers, json={"public_key": _test_public_key(20)})
    assert registration.status_code == 202
    intent_id = registration.json()["id"]

    signer = Ed25519PrivateKey.generate()
    public = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    options = dict(intent_id=intent_id, expected_server_id=server_id,
                   expected_account_id=alice, confirmed=True)
    monkeypatch.delenv("WNT_CONTROLLER_PROVISION_LAB", raising=False)
    with pytest.raises(LabIssuanceError):
        issue_lab_add(db, signer, **options)
    monkeypatch.setenv("WNT_CONTROLLER_PROVISION_LAB", "1")
    with pytest.raises(LabIssuanceError):
        issue_lab_add(db, signer, **{**options, "confirmed": False})
    with pytest.raises(LabIssuanceError):
        issue_lab_add(db, signer, **{**options, "expected_account_id": bob})

    envelope = issue_lab_add(db, signer, **options)
    payload = verify_add(envelope, public, server_id)
    assert payload["public_key"] == _test_public_key(20)
    assert payload["intent_id"] == intent_id
    assert payload["revision"] == 1
    assert payload["allowed_ip"] == "198.51.100.2/32"
    assert c.get("/v1/admin/peer-intents", headers=admin).json()[0]["applied"] is False

    # Synthetic protocol test fixture only: exercises the offline verifier,
    # never imports a receipt or marks a real peer applied. Actual kernel
    # observation generation is exercised in the server-agent traffic lab.
    import base64
    import hashlib
    import json
    from wnt_control.lab_provision import verify_lab_observation
    from wnt_control.node_identity import enroll_node_identity
    from wnt_agent.core import canonical

    node = Ed25519PrivateKey.generate()
    node_public = node.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    observed_at = payload["expires_at"] - 120
    fixture = {
        "version": 1, "kind": "lab_peer_add_observation",
        "status": "lab_peer_observed_only", "intent_id": intent_id,
        "server_id": server_id, "revision": 1, "public_key": payload["public_key"],
        "allowed_ip": "198.51.100.2/32", "server_public_key": _test_public_key(21),
        "job_sha256": hashlib.sha256(envelope).hexdigest(),
        "observed_at": observed_at, "expires_at": observed_at + 60,
    }

    def signed_fixture(value, key=node):
        return canonical({"payload": value, "signature": base64.b64encode(
            key.sign(canonical(value))).decode("ascii")})

    def check(receipt):
        return verify_lab_observation(db, envelope, receipt, public, **options)

    with pytest.raises(LabIssuanceError, match="Trusted laboratory node"):
        check(signed_fixture(fixture))
    enroll_node_identity(db, server_id, node_public)
    assert check(signed_fixture(fixture))["server_public_key"] == _test_public_key(21)
    with pytest.raises(LabIssuanceError):
        check(signed_fixture(fixture, signer))
    for changes in ({"job_sha256": "0" * 64}, {"revision": True},
                    {"allowed_ip": "0.0.0.0/0"}, {"server_public_key": payload["public_key"]},
                    {"observed_at": observed_at - 120, "expires_at": observed_at - 60}):
        with pytest.raises(LabIssuanceError):
            check(signed_fixture({**fixture, **changes}))
    tampered = json.loads(signed_fixture(fixture))
    tampered["payload"]["server_public_key"] = _test_public_key(22)
    with pytest.raises(LabIssuanceError):
        check(canonical(tampered))
    assert c.get("/v1/admin/peer-intents", headers=admin).json()[0]["applied"] is False

    # Revocation must prevent issuing a fresh addition; the old envelope
    # remains a short-lived snapshot and requires the lab replay guard.
    assert c.delete(grant, headers=admin).status_code == 204
    with pytest.raises(LabIssuanceError):
        issue_lab_add(db, signer, **options)
    with pytest.raises(LabIssuanceError):
        check(signed_fixture(fixture))
    assert c.put(grant, headers=admin).status_code == 204
    with pytest.raises(LabIssuanceError):
        issue_lab_add(db, signer, **options)


def test_lab_issuer_rejects_multiple_peers_and_nonlab_server(env, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from wnt_control.lab_provision import issue_lab_add, LabIssuanceError

    c, db = env
    monkeypatch.setenv("WNT_CONTROLLER_PROVISION_LAB", "1")
    admin = login(c)
    alice, headers = add_user(c, admin, "alice")
    signer = Ed25519PrivateKey.generate()
    for endpoint in ("203.0.113.10", "192.0.2.1"):
        server = c.post("/v1/admin/servers", headers=admin, json={
            "name": "Test " + endpoint, "region": "LAB", "endpoint": endpoint,
            "port": 51820, "protocol": "wireguard",
        })
        assert server.status_code == 201
        server_id = server.json()["id"]
        assert c.put(f"/v1/admin/users/{alice}/servers/{server_id}", headers=admin).status_code == 204
        intents = []
        for index in range(1 if endpoint == "203.0.113.10" else 2):
            device = c.post("/v1/devices", headers=headers, json={"platform": "android"})
            assert device.status_code == 201
            result = c.post(f"/v1/devices/{device.json()['id']}/peers/{server_id}",
                            headers=headers,
                            json={"public_key": _test_public_key(30 + index + (2 if endpoint == "192.0.2.1" else 0))})
            assert result.status_code == 202
            intents.append(result.json()["id"])
        for intent in intents:
            with pytest.raises(LabIssuanceError):
                issue_lab_add(db, signer, intent_id=intent, expected_server_id=server_id,
                              expected_account_id=alice, confirmed=True)


def test_admin_p2p_policy_revision_and_isolation(env):
    from wnt_control.db import Audit, Server
    c, db = env
    a = login(c)
    _, user = add_user(c, a, "p2p-user")
    first, second = add_server(c, a), add_server(c, a, "Other VPN")
    path = f"/v1/admin/servers/{first}/p2p-policy"
    other = f"/v1/admin/servers/{second}/p2p-policy"
    initial = {"server_id": first, "block_p2p": False, "revision": 0,
               "enforcement_status": "unverified"}
    assert c.get(path, headers=a).json() == initial
    assert c.get(path).status_code == 401
    assert c.get(path, headers=user).status_code == 403
    payload = {"block_p2p": True, "expected_revision": 0}
    assert c.put(path, headers=user, json=payload).status_code == 403
    assert c.put(path, headers=a, json={**payload, "block_p2p": "true"}).status_code == 422
    assert c.put(path, headers=a, json={**payload, "unexpected": True}).status_code == 422
    assert c.put(path, headers=a, json=payload).json() == {
        **initial, "block_p2p": True, "revision": 1}
    assert c.put(path, headers=a, json=payload).status_code == 409
    assert c.put(path, headers=a, json={**payload, "expected_revision": 1}).json()["revision"] == 1
    assert c.get(other, headers=a).json()["block_p2p"] is False
    with db.session() as s:
        assert s.get(Server, first).block_p2p is True
    assert c.put(path, headers=a, json={"block_p2p": False, "expected_revision": 1}).json() == {
        **initial, "revision": 2}
    with db.session() as s:
        actions = set(s.scalars(select(Audit.action).where(Audit.subject_id == first)))
        assert {"p2p.block", "p2p.allow"} <= actions
