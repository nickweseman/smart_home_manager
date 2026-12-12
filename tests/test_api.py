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

        state = client.get("/api/state").json()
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
