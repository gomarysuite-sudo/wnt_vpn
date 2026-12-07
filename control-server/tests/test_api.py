import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from wnt_control.app import create_app
from wnt_control.db import AuthSession, Base, User, bootstrap_admin, now

PASSWORD = "development-password-only"

@pytest.fixture
def env(tmp_path):
    url = os.getenv("WNT_TEST_DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    app = create_app(url)
    db = app.state.db
    db.initialize()
    bootstrap_admin(db, "master", PASSWORD)
    with TestClient(app) as c:
        yield c, db
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()

def login(c, username="master", password=PASSWORD):
    r = c.post("/v1/auth/login", json={"username": username, "password": password})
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
