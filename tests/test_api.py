from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path, api_token: str = "") -> TestClient:
    cfg = Settings(
        enforcer="noop",
        db_path=tmp_path / "test.db",
        api_token=api_token,
    )
    app = create_app(cfg=cfg, start_background=False)
    return TestClient(app)


def test_full_device_group_override_shortcut_and_panic_flow(tmp_path: Path):
    with _make_client(tmp_path) as client:
        # Create two devices (one protected)
        d1 = client.post(
            "/api/devices",
            json={"mac": "aa:bb:cc:00:00:01", "name": "Noah iPad", "last_ip": "192.168.1.61"},
        ).json()["id"]
        d2 = client.post(
            "/api/devices",
            json={"mac": "aa:bb:cc:00:00:02", "name": "Dad iPhone", "last_ip": "192.168.1.20", "protected": True},
        ).json()["id"]

        # Refuses to block protected device
        r_prot = client.post(f"/api/devices/{d2}/rule", json={"action": "block"})
        assert r_prot.status_code == 400

        # Create Kids group containing Noah iPad
        gid = client.post("/api/groups", json={"name": "Kids", "device_ids": [d1]}).json()["id"]

        # Pause Kids via iOS Shortcut endpoint
        r_sc = client.post("/api/shortcuts/group/Kids/block?minutes=60")
        assert r_sc.status_code == 200

        state_res = client.get("/api/state")
        assert "no-store" in state_res.headers.get("cache-control", "")
        state = state_res.json()
        noah = next(d for d in state["devices"] if d["id"] == d1)
        assert noah["blocked"] is True
        assert state["enforcer"]["active_targets"] == 1

        # Exempt Noah iPad individually while Kids stays paused
        r_ex = client.post("/api/shortcuts/device/Noah%20iPad/allow?minutes=30")
        assert r_ex.status_code == 200
        state2 = client.get("/api/state").json()
        noah2 = next(d for d in state2["devices"] if d["id"] == d1)
        assert noah2["blocked"] is False
        assert state2["enforcer"]["active_targets"] == 0

        # Clear Noah override -> immediately falls back to Kids group pause
        client.delete(f"/api/devices/{d1}/rules")
        state3 = client.get("/api/state").json()
        assert next(d for d in state3["devices"] if d["id"] == d1)["blocked"] is True

        # Panic release-all unblocks everything
        r_panic = client.post("/api/panic/release-all")
        assert r_panic.status_code == 200
        assert r_panic.json()["cleared_rules"] >= 1
        state4 = client.get("/api/state").json()
        assert state4["enforcer"]["active_targets"] == 0
        assert next(d for d in state4["devices"] if d["id"] == d1)["blocked"] is False


def test_optional_api_token_auth(tmp_path: Path):
    with _make_client(tmp_path, api_token="secret123") as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/state").status_code == 401
        assert client.get("/api/state", headers={"Authorization": "Bearer secret123"}).status_code == 200
        assert client.get("/api/state?token=secret123").status_code == 200


def test_favorites_delete_and_legacy_db_migration(tmp_path: Path):
    import sqlite3

    # Create a legacy DB lacking `favorite` and `vendor` columns to test idempotent migration
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL DEFAULT '',
            hostname TEXT NOT NULL DEFAULT '',
            last_ip TEXT NOT NULL DEFAULT '',
            connection_type TEXT NOT NULL DEFAULT '',
            active INTEGER NOT NULL DEFAULT 0,
            last_seen TEXT NOT NULL,
            protected INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO devices (mac, name, hostname, last_ip, active, last_seen, protected)
        VALUES ('00:11:22:00:00:01', 'Switch', 'Switch', '192.168.1.74', 1, '2026-12-12T00:00:00Z', 0);
        """
    )
    conn.commit()
    conn.close()

    cfg = Settings(enforcer="noop", db_path=db_path)
    app = create_app(cfg=cfg, start_background=False)
    with TestClient(app) as client:
        state_res = client.get("/api/state")
        assert "no-store" in state_res.headers.get("cache-control", "")
        state = state_res.json()
        assert len(state["devices"]) == 1
        sw = state["devices"][0]
        assert sw["favorite"] is False
        assert sw["vendor"] == ""

        # Star Switch via PATCH, then bulk update via PUT /api/favorites
        assert client.patch(f"/api/devices/{sw['id']}", json={"favorite": True}).status_code == 200
        assert client.get("/api/state").json()["devices"][0]["favorite"] is True

        d2 = client.post(
            "/api/devices",
            json={"mac": "00:11:22:00:00:02", "name": "Stale Ghost", "last_ip": ""},
        ).json()["id"]
        assert client.put("/api/favorites", json={"device_ids": [sw["id"]]}).status_code == 200
        devs = {d["id"]: d for d in client.get("/api/state").json()["devices"]}
        assert devs[sw["id"]]["favorite"] is True
        assert devs[d2]["favorite"] is False

        # Delete stale device succeeds; deleting protected fails
        assert client.delete(f"/api/devices/{d2}").status_code == 200
        assert len(client.get("/api/state").json()["devices"]) == 1

        d_prot = client.post(
            "/api/devices",
            json={"mac": "00:11:22:00:00:03", "name": "Admin", "protected": True},
        ).json()["id"]
        assert client.delete(f"/api/devices/{d_prot}").status_code == 400
