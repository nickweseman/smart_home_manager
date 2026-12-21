from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.enforcers.noop import NoopEnforcer
from app.main import create_app
from app.mcp import READ_TOOLS, TOOLS
from app.mcp_auth import hash_bearer_token, parse_scrypt_hash, verify_bearer_token
from app.mcp_oauth import OAuthServer, _b64url_encode

PUBLIC_ORIGIN = "https://wifi.example.test"
STATIC_TOKEN = "shm_test_static_bearer_token_0123456789abcdef"


def _pkce_pair(verifier: str = "test-pkce-verifier-string-with-sufficient-length-43-chars") -> tuple[str, str]:
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _make_app(
    tmp_path: Path,
    *,
    signing_key: str = "test-oauth-signing-key-at-least-32-chars-long-012345",
    static_client: dict | None = None,
    dcr_max_clients: int = 50,
    dcr_rate_limit_count: int = 20,
    access_token_ttl: int = 3600,
) -> tuple[TestClient, OAuthServer, Path]:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    token_hash = parse_scrypt_hash(hash_bearer_token(STATIC_TOKEN))
    oauth = OAuthServer(
        public_url=PUBLIC_ORIGIN,
        signing_key=signing_key,
        store_path=data_dir / "oauth_store.json",
        static_client=static_client,
        dcr_max_clients=dcr_max_clients,
        dcr_rate_limit_count=dcr_rate_limit_count,
        access_token_ttl=access_token_ttl,
    )
    cfg = Settings(
        enforcer="noop",
        db_path=tmp_path / "test.db",
        data_dir=data_dir,
        public_url=PUBLIC_ORIGIN,
        api_token="",
    )
    app = create_app(
        cfg=cfg,
        enforcer=NoopEnforcer(),
        start_background=False,
        mcp_static_token_hash=token_hash,
        oauth_server=oauth,
    )
    return TestClient(app), oauth, data_dir


def _rpc(client: TestClient, token: str | None, method: str, params: dict | None = None, req_id: int = 1, headers: dict | None = None):
    hdrs = dict(headers or {})
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return client.post("/mcp", json=payload, headers=hdrs)


def _complete_oauth_flow(
    client: TestClient,
    *,
    redirect_uri: str = "https://client.example.test/callback",
    requested_scope: str = "wifi:read wifi:write",
    grant_scopes: list[str] | None = None,
    client_name: str = "Gemini Test",
    auth_method: str = "none",
) -> dict:
    # 1. DCR
    reg = client.post(
        "/oauth/register",
        json={
            "client_name": client_name,
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": auth_method,
        },
    )
    assert reg.status_code == 201, reg.text
    reg_data = reg.json()
    cid = reg_data["client_id"]
    csec = reg_data.get("client_secret")

    # 2. GET /oauth/authorize
    verifier, challenge = _pkce_pair()
    auth_get = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "state": "xyz-state",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": requested_scope,
            "resource": f"{PUBLIC_ORIGIN}/mcp",
        },
        follow_redirects=False,
    )
    assert auth_get.status_code == 200
    assert "Approve Smart Home Manager MCP" in auth_get.text
    assert "client.example.test" in auth_get.text
    # Ensure form-action 'self' is NOT in CSP (Chromium/Edge redirect gotcha)
    assert "form-action" not in auth_get.headers.get("content-security-policy", "")

    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', auth_get.text)
    assert m, "Missing CSRF token in consent HTML"
    csrf_token = m.group(1)

    # 3. POST /oauth/authorize
    scopes_to_grant = grant_scopes if grant_scopes is not None else requested_scope.split()
    auth_post = client.post(
        "/oauth/authorize",
        data={"csrf_token": csrf_token, "decision": "approve", "scope": scopes_to_grant},
        follow_redirects=False,
    )
    assert auth_post.status_code == 302
    loc = auth_post.headers["location"]
    parsed = urlparse(loc)
    qs = parse_qs(parsed.query)
    assert qs["state"] == ["xyz-state"]
    code = qs["code"][0]

    # 4. POST /oauth/token
    token_data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "client_id": cid,
    }
    if csec and auth_method == "client_secret_post":
        token_data["client_secret"] = csec
    headers = {}
    if csec and auth_method == "client_secret_basic":
        basic = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {basic}"
        token_data.pop("client_id")

    tok = client.post("/oauth/token", data=token_data, headers=headers)
    assert tok.status_code == 200, tok.text
    body = tok.json()
    body["client_id"] = cid
    body["client_secret"] = csec
    body["code"] = code
    body["verifier"] = verifier
    body["redirect_uri"] = redirect_uri
    return body


def test_scrypt_hash_and_verify():
    h = hash_bearer_token(STATIC_TOKEN)
    parsed = parse_scrypt_hash(h)
    assert verify_bearer_token(STATIC_TOKEN, parsed)
    assert not verify_bearer_token("wrong-token", parsed)


def test_unauthenticated_mcp_returns_401_with_resource_metadata(tmp_path: Path):
    client, _, _ = _make_app(tmp_path)
    with client:
        res = _rpc(client, None, "initialize")
        assert res.status_code == 401
        www = res.headers["www-authenticate"]
        assert f'resource_metadata="{PUBLIC_ORIGIN}/.well-known/oauth-protected-resource"' in www
        assert 'scope="wifi:read wifi:write"' in www

        assert client.get("/mcp").status_code == 405
        assert client.get("/mcp").headers["allow"] == "POST"
        assert client.delete("/mcp").status_code == 204


def test_static_bearer_full_access_and_protocol_versions(tmp_path: Path):
    client, _, _ = _make_app(tmp_path)
    with client:
        init = _rpc(client, STATIC_TOKEN, "initialize", {"protocolVersion": "2025-11-25"})
        assert init.status_code == 200
        assert init.json()["result"]["protocolVersion"] == "2025-11-25"
        assert init.json()["result"]["serverInfo"]["name"] == "smart-home-manager"

        # Notification returns 202
        notif = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Authorization": f"Bearer {STATIC_TOKEN}"},
        )
        assert notif.status_code == 202

        ping = _rpc(client, STATIC_TOKEN, "ping")
        assert ping.status_code == 200
        assert ping.json()["result"] == {}

        tools = _rpc(client, STATIC_TOKEN, "tools/list")
        assert tools.status_code == 200
        names = {t["name"] for t in tools.json()["result"]["tools"]}
        assert names == {t["name"] for t in TOOLS}


def test_oauth_discovery_metadata(tmp_path: Path):
    client, _, _ = _make_app(tmp_path)
    with client:
        for path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            r = client.get(path)
            assert r.status_code == 200
            data = r.json()
            assert data["resource"] == f"{PUBLIC_ORIGIN}/mcp"
            assert data["authorization_servers"] == [PUBLIC_ORIGIN]
            assert data["scopes_supported"] == ["wifi:read", "wifi:write"]

        as_meta = client.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200
        meta = as_meta.json()
        assert meta["issuer"] == PUBLIC_ORIGIN
        assert meta["authorization_endpoint"] == f"{PUBLIC_ORIGIN}/oauth/authorize"
        assert meta["token_endpoint"] == f"{PUBLIC_ORIGIN}/oauth/token"
        assert meta["registration_endpoint"] == f"{PUBLIC_ORIGIN}/oauth/register"
        assert meta["code_challenge_methods_supported"] == ["S256"]


def test_oauth_full_flow_and_hashed_persistence(tmp_path: Path):
    client, _, data_dir = _make_app(tmp_path)
    with client:
        flow = _complete_oauth_flow(client, requested_scope="wifi:read wifi:write offline_access")
        access_token = flow["access_token"]
        refresh_token = flow["refresh_token"]

        # Refresh token is persisted hashed-only (plaintext never on disk)
        store_text = (data_dir / "oauth_store.json").read_text(encoding="utf-8")
        assert refresh_token not in store_text
        assert hashlib.sha256(refresh_token.encode("utf-8")).hexdigest() in store_text

        # Can call read and write tools
        res = _rpc(client, access_token, "tools/call", {"name": "get_status", "arguments": {}})
        assert res.status_code == 200
        assert res.json()["result"]["isError"] is False

        # Replaying authorization code revokes the token family
        replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": flow["code"],
                "redirect_uri": flow["redirect_uri"],
                "code_verifier": flow["verifier"],
                "client_id": flow["client_id"],
            },
        )
        assert replay.status_code == 400
        assert _rpc(client, access_token, "ping").status_code == 401


def test_oauth_scope_enforcement_read_only_cannot_write(tmp_path: Path):
    client, _, _ = _make_app(tmp_path)
    with client:
        flow = _complete_oauth_flow(
            client,
            requested_scope="wifi:read wifi:write",
            grant_scopes=["wifi:read"],
        )
        token = flow["access_token"]
        assert flow["scope"] == "wifi:read"

        # tools/list exposes only READ_TOOLS
        listed = _rpc(client, token, "tools/list")
        assert listed.status_code == 200
        listed_names = {t["name"] for t in listed.json()["result"]["tools"]}
        assert listed_names == READ_TOOLS

        # Read tool succeeds
        ok = _rpc(client, token, "tools/call", {"name": "list_groups", "arguments": {}})
        assert ok.status_code == 200
        assert ok.json()["result"]["isError"] is False

        # Write tool is rejected with 403 insufficient_scope
        denied = _rpc(
            client,
            token,
            "tools/call",
            {"name": "pause_group", "arguments": {"group": "Everyone"}},
        )
        assert denied.status_code == 403
        www = denied.headers["www-authenticate"]
        assert 'error="insufficient_scope"' in www
        assert 'scope="wifi:write"' in www


def test_oauth_refresh_rotation_and_reuse_revokes_family(tmp_path: Path):
    client, _, _ = _make_app(tmp_path)
    with client:
        flow = _complete_oauth_flow(client, auth_method="client_secret_basic")
        r1 = flow["refresh_token"]
        cid = flow["client_id"]
        csec = flow["client_secret"]
        basic = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
        headers = {"Authorization": f"Basic {basic}"}

        # Rotate r1 -> r2
        rot = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": r1},
            headers=headers,
        )
        assert rot.status_code == 200
        r2 = rot.json()["refresh_token"]
        a2 = rot.json()["access_token"]
        assert r2 != r1
        assert _rpc(client, a2, "ping").status_code == 200

        # Reuse r1 -> revokes entire family (r2 and a2 both stop working!)
        reuse = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": r1},
            headers=headers,
        )
        assert reuse.status_code == 400
        assert _rpc(client, a2, "ping").status_code == 401
        r2_try = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": r2},
            headers=headers,
        )
        assert r2_try.status_code == 400


def test_oauth_rejects_expired_wrong_audience_and_revoked_tokens(tmp_path: Path):
    signing_key = "test-oauth-signing-key-at-least-32-chars-long-012345"
    client, oauth, _ = _make_app(tmp_path, signing_key=signing_key)
    with client:
        flow = _complete_oauth_flow(client)
        good_token = flow["access_token"]
        assert _rpc(client, good_token, "ping").status_code == 200

        # Forge a token with wrong audience using the same signing key
        def _mint(payload: dict) -> str:
            h = _b64url_encode(json.dumps({"alg": "HS256", "typ": "at+jwt"}).encode())
            p = _b64url_encode(json.dumps(payload).encode())
            sig = hmac.new(signing_key.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
            return f"{h}.{p}.{_b64url_encode(sig)}"

        now = int(time.time())
        wrong_aud = _mint(
            {
                "iss": PUBLIC_ORIGIN,
                "sub": "nick",
                "aud": "https://other.example.test/mcp",
                "client_id": flow["client_id"],
                "scope": "wifi:read",
                "fam": "fam1",
                "iat": now,
                "exp": now + 3600,
            }
        )
        expired = _mint(
            {
                "iss": PUBLIC_ORIGIN,
                "sub": "nick",
                "aud": f"{PUBLIC_ORIGIN}/mcp",
                "client_id": flow["client_id"],
                "scope": "wifi:read",
                "fam": "fam1",
                "iat": now - 7200,
                "exp": now - 10,
            }
        )
        assert _rpc(client, wrong_aud, "ping").status_code == 401
        assert _rpc(client, expired, "ping").status_code == 401

        # Instant revocation kills OAuth token while static bearer keeps working
        oauth.revoke_all_grants()
        assert _rpc(client, good_token, "ping").status_code == 401
        assert _rpc(client, STATIC_TOKEN, "ping").status_code == 200


def test_oauth_pkce_required_and_dcr_cap_and_static_client(tmp_path: Path):
    static_secret = "static-secret-value-for-fallback-client"
    static_client = {
        "client_id": "static-gemini-client",
        "client_name": "Static Gemini",
        "redirect_uris": [],
        "token_endpoint_auth_method": "client_secret_post",
        "client_secret_hash": hashlib.sha256(static_secret.encode()).hexdigest(),
        "static": True,
    }
    client, _, _ = _make_app(
        tmp_path,
        static_client=static_client,
        dcr_max_clients=2,
        dcr_rate_limit_count=5,
    )
    with client:
        # DCR cap enforcement
        for i in range(2):
            r = client.post(
                "/oauth/register",
                json={"client_name": f"C{i}", "redirect_uris": ["https://a.example.test/cb"]},
            )
            assert r.status_code == 201
        over = client.post(
            "/oauth/register",
            json={"client_name": "C3", "redirect_uris": ["https://a.example.test/cb"]},
        )
        assert over.status_code == 429

        # Reject plain PKCE
        plain = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "static-gemini-client",
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/project-123",
                "code_challenge": "a" * 45,
                "code_challenge_method": "plain",
            },
            follow_redirects=False,
        )
        assert plain.status_code == 302
        assert "error=invalid_request" in plain.headers["location"]

        # Static client accepts Google redirect URI and completes flow with S256
        verifier, challenge = _pkce_pair()
        g = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "static-gemini-client",
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/project-123",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        assert g.status_code == 200
        csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text).group(1)
        p = client.post(
            "/oauth/authorize",
            data={"csrf_token": csrf, "decision": "approve", "scope": ["wifi:read"]},
            follow_redirects=False,
        )
        code = parse_qs(urlparse(p.headers["location"]).query)["code"][0]
        tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/project-123",
                "code_verifier": verifier,
                "client_id": "static-gemini-client",
                "client_secret": static_secret,
            },
        )
        assert tok.status_code == 200
        assert _rpc(client, tok.json()["access_token"], "ping").status_code == 200


def test_mcp_read_write_tools_and_protected_safety(tmp_path: Path):
    client, _, _ = _make_app(tmp_path)
    with client:
        # Seed devices via REST API
        d1 = client.post(
            "/api/devices",
            json={"mac": "aa:bb:cc:dd:ee:01", "name": "Kids iPad", "last_ip": "192.168.1.50"},
        ).json()
        d2 = client.post(
            "/api/devices",
            json={
                "mac": "aa:bb:cc:dd:ee:02",
                "name": "Admin Phone",
                "last_ip": "192.168.1.51",
                "protected": True,
            },
        ).json()

        def call(name: str, arguments: dict | None = None) -> dict:
            r = _rpc(client, STATIC_TOKEN, "tools/call", {"name": name, "arguments": arguments or {}})
            assert r.status_code == 200, r.text
            return r.json()["result"]

        # Create group & pause it
        cg = call("create_group", {"name": "Kids", "device_ids": [d1["id"]]})
        assert not cg["isError"]
        gid = json.loads(cg["content"][0]["text"])["id"]

        pg = call("pause_group", {"group": "Kids", "duration_minutes": 30})
        assert not pg["isError"]

        st = json.loads(call("get_status")["content"][0]["text"])
        assert st["counts"]["blocked_devices"] == 1
        assert st["paused_groups"][0]["name"] == "Kids"

        # Protected device cannot be paused, deleted, or unprotected via MCP
        assert call("pause_device", {"device": "Admin Phone"})["isError"] is True
        assert call("delete_device", {"device": d2["id"]})["isError"] is True
        assert call("update_device", {"device": d2["id"], "protected": False})["isError"] is True

        # Device override beats paused group
        assert not call("unpause_device", {"device": "Kids iPad", "duration_minutes": 15})["isError"]
        devs = json.loads(call("list_devices", {"blocked_only": True})["content"][0]["text"])
        assert devs["count"] == 0

        # Clear device override -> back to paused by group
        assert not call("clear_device_override", {"device": d1["id"]})["isError"]
        devs = json.loads(call("list_devices", {"blocked_only": True})["content"][0]["text"])
        assert devs["count"] == 1

        # Schedule CRUD
        cs = call(
            "create_schedule",
            {
                "name": "Bedtime",
                "target_type": "group",
                "target_id": gid,
                "days_mask": 31,
                "start_local": "21:00",
                "end_local": "07:00",
            },
        )
        assert not cs["isError"]
        sid = json.loads(cs["content"][0]["text"])["id"]
        assert not call("update_schedule", {"schedule_id": sid, "enabled": False})["isError"]
        scheds = json.loads(call("list_schedules")["content"][0]["text"])
        assert scheds["count"] == 1 and scheds["schedules"][0]["enabled"] is False
        assert not call("delete_schedule", {"schedule_id": sid})["isError"]

        # Panic release clears block
        panic = json.loads(call("panic_release_all")["content"][0]["text"])
        assert panic["cleared_rules"] >= 1
        devs = json.loads(call("list_devices", {"blocked_only": True})["content"][0]["text"])
        assert devs["count"] == 0

        # Audit log recorded mcp:bearer actor
        audit = json.loads(call("get_audit_log", {"limit": 10})["content"][0]["text"])
        assert any(e["actor"] == "mcp:bearer" for e in audit["entries"])

        # Cannot edit/delete system group Everyone
        assert call("update_group", {"group": "Everyone", "name": "All"})["isError"] is True
        assert call("delete_group", {"group": "Everyone"})["isError"] is True


def test_resolve_manual_rule_window_logic():
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo

    from app.resolver import resolve_manual_rule_window

    tz = ZoneInfo("America/Chicago")
    # 2026-12-21 13:00 CST (19:00 UTC)
    now_utc = datetime(2026, 12, 21, 19, 0, tzinfo=timezone.utc)

    # 20:00 later today -> same day 20:00 CST (next day 02:00 UTC)
    s, e, fut = resolve_manual_rule_window(
        starts_at="20:00", ends_at=None, duration_minutes=None, tz_name="America/Chicago", now_utc=now_utc
    )
    assert fut is True
    assert s.astimezone(tz) == datetime(2026, 12, 21, 20, 0, tzinfo=tz)
    assert e is None

    # 10:00 already passed -> tomorrow 10:00 CST
    s2, e2, fut2 = resolve_manual_rule_window(
        starts_at="10:00", ends_at=None, duration_minutes=60, tz_name="America/Chicago", now_utc=now_utc
    )
    assert fut2 is True
    assert s2.astimezone(tz) == datetime(2026, 12, 22, 10, 0, tzinfo=tz)
    assert e2.astimezone(tz) == datetime(2026, 12, 22, 11, 0, tzinfo=tz)

    # Overnight ends_at wraps to next morning
    s3, e3, _ = resolve_manual_rule_window(
        starts_at="20:00", ends_at="07:00", duration_minutes=None, tz_name="America/Chicago", now_utc=now_utc
    )
    assert s3.astimezone(tz) == datetime(2026, 12, 21, 20, 0, tzinfo=tz)
    assert e3.astimezone(tz) == datetime(2026, 12, 22, 7, 0, tzinfo=tz)

    # Reject both duration_minutes and ends_at
    with pytest.raises(ValueError, match="not both"):
        resolve_manual_rule_window(
            starts_at="20:00", ends_at="22:00", duration_minutes=60, tz_name="America/Chicago", now_utc=now_utc
        )

    # Reject past ISO timestamp
    with pytest.raises(ValueError, match="future"):
        resolve_manual_rule_window(
            starts_at="2026-12-21T12:00:00-06:00",
            ends_at=None,
            duration_minutes=None,
            tz_name="America/Chicago",
            now_utc=now_utc,
        )


def test_one_off_scheduled_downtime_via_mcp_and_rest(tmp_path: Path):
    from datetime import datetime, timedelta, timezone

    client, _, _ = _make_app(tmp_path)
    with client:
        d1 = client.post(
            "/api/devices",
            json={"mac": "aa:bb:cc:dd:ee:11", "name": "Kids Tablet", "last_ip": "192.168.1.60"},
        ).json()
        g1 = client.post("/api/groups", json={"name": "Kids", "device_ids": [d1["id"]]}).json()

        def call(name: str, arguments: dict | None = None) -> dict:
            r = _rpc(client, STATIC_TOKEN, "tools/call", {"name": name, "arguments": arguments or {}})
            assert r.status_code == 200, r.text
            return r.json()["result"]

        # Schedule a one-off pause 2 hours from now (without creating a recurring schedule)
        start_future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        res = call("pause_group", {"group": "Kids", "starts_at": start_future, "duration_minutes": 90})
        assert not res["isError"]
        body = json.loads(res["content"][0]["text"])
        assert body["scheduled"] is True
        assert body["starts_at"] == start_future
        assert body["ends_at"] is not None

        # Schedules tab stays empty; device is NOT blocked yet; pending_rule is visible in REST & MCP
        state = client.get("/api/state").json()
        assert state["schedules"] == []
        kids_grp = next(g for g in state["groups"] if g["id"] == g1["id"])
        assert kids_grp["action"] == "none"
        assert kids_grp["pending_rule"]["action"] == "block"
        assert kids_grp["pending_rule"]["starts_at"] == start_future

        st = json.loads(call("get_status")["content"][0]["text"])
        assert st["counts"]["blocked_devices"] == 0
        assert st["counts"]["pending_one_off"] == 1
        assert st["pending_one_off"][0]["target_name"] == "Kids"

        # An active allow override + a future pause can coexist, and pending_only=True cancels only the future one
        assert not call("unpause_group", {"group": "Kids", "duration_minutes": 30})["isError"]
        assert not call("pause_group", {"group": "Kids", "starts_at": start_future})["isError"]
        cleared = json.loads(
            call("clear_group_override", {"group": "Kids", "pending_only": True})["content"][0]["text"]
        )
        assert cleared["cleared"] == 1
        state2 = client.get("/api/state").json()
        kids_grp2 = next(g for g in state2["groups"] if g["id"] == g1["id"])
        assert kids_grp2["action"] == "allow"
        assert kids_grp2["pending_rule"] is None

        # REST API also supports starts_at + pending_only cancel
        r_post = client.post(
            f"/api/devices/{d1['id']}/rule",
            json={"action": "block", "starts_at": start_future, "duration_minutes": 45},
        )
        assert r_post.status_code == 200
        assert r_post.json()["scheduled"] is True
        r_del = client.delete(f"/api/devices/{d1['id']}/rules?pending_only=true")
        assert r_del.status_code == 200
        assert r_del.json()["cleared"] == 1
