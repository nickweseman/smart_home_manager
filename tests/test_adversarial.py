"""Adversarial / edge-case tests: malformed input, safety guards, and stale-state hazards."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, normalize_mac
from app.enforcers.base import BaseEnforcer, BlockedTarget
from app.main import create_app
from app.resolver import (
    ScheduleRecord,
    is_schedule_active,
    schedule_active_ends_at_utc,
)

GW = "192.168.1.254"


class RecordingEnforcer(BaseEnforcer):
    name = "recording"

    def __init__(self) -> None:
        self.targets: list[BlockedTarget] = []
        self.released = 0

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def sync(self, targets: list[BlockedTarget]) -> None:
        self.targets = list(targets)

    def release_all(self) -> None:
        self.released += 1
        self.targets = []

    def status(self) -> dict:
        return {"enforcer": self.name, "active_targets": len(self.targets)}


@pytest.fixture()
def env(tmp_path: Path):
    enf = RecordingEnforcer()
    cfg = Settings(enforcer="noop", db_path=tmp_path / "adv.db", api_token="", gateway_ip=GW)
    app = create_app(cfg=cfg, enforcer=enf, start_background=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, enf, app


def _dev(client, mac, name="Dev", ip="192.168.1.50", **extra):
    res = client.post("/api/devices", json={"mac": mac, "name": name, "last_ip": ip, **extra})
    assert res.status_code == 201, res.text
    return res.json()["id"]


# ---------------------------------------------------------------- MAC / IP input validation


@pytest.mark.parametrize(
    "mac",
    [
        "ff:ff:ff:ff:ff:ff",  # broadcast -> would poison every host on the LAN
        "01:00:5e:00:00:01",  # IPv4 multicast
        "33:33:00:00:00:01",  # IPv6 multicast
        "00:00:00:00:00:00",  # null
        "zz:zz:zz:zz:zz:zz",  # not hex
        "a:b:c:d:e:f:",       # single-char octets
        "aa:bb:cc:dd:ee",     # too short
        "aa:bb:cc:dd:ee:ff:00",
    ],
)
def test_create_device_rejects_unsafe_or_malformed_mac(env, mac):
    client, _, _ = env
    res = client.post("/api/devices", json={"mac": mac, "name": "x"})
    assert res.status_code in (400, 422), res.text


def test_create_device_accepts_common_mac_spellings_and_dedupes(env):
    client, _, _ = env
    assert client.post("/api/devices", json={"mac": "AA-BB-CC-00-00-10"}).status_code == 201
    # Same MAC, different spelling -> conflict, not a second row
    assert client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:10"}).status_code == 409
    assert client.post("/api/devices", json={"mac": " AA:BB:CC:00:00:10 "}).status_code == 409


@pytest.mark.parametrize("ip", ["not-an-ip", "999.1.1.1", "192.168.1", "::1", "192.168.1.1/24"])
def test_create_device_rejects_invalid_ip(env, ip):
    client, _, _ = env
    res = client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:20", "last_ip": ip})
    assert res.status_code in (400, 422), res.text


def test_manual_device_with_gateway_ip_is_never_enforced(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:21", "Impostor", GW)
    assert client.post(f"/api/devices/{d}/rule", json={"action": "block"}).status_code == 200
    assert enf.targets == []


def test_normalize_mac_does_not_mangle_junk():
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("") == ""
    assert normalize_mac(None) == ""


# ---------------------------------------------------------------- Groups: bad references & names


def test_group_create_with_unknown_device_ids_does_not_500(env):
    client, _, _ = env
    res = client.post("/api/groups", json={"name": "Ghosts", "device_ids": [9999]})
    assert res.status_code < 500, res.text


def test_group_update_with_unknown_device_ids_does_not_500(env):
    client, _, _ = env
    gid = client.post("/api/groups", json={"name": "Kids"}).json()["id"]
    res = client.patch(f"/api/groups/{gid}", json={"device_ids": [12345]})
    assert res.status_code < 500, res.text


def test_group_rename_to_whitespace_is_rejected(env):
    client, _, _ = env
    gid = client.post("/api/groups", json={"name": "Kids"}).json()["id"]
    res = client.patch(f"/api/groups/{gid}", json={"name": "   "})
    assert res.status_code in (400, 422)
    names = [g["name"] for g in client.get("/api/state").json()["groups"]]
    assert "Kids" in names and "" not in names


def test_group_name_collides_with_everyone_case_insensitively(env):
    client, _, _ = env
    assert client.post("/api/groups", json={"name": "everyone"}).status_code == 409
    gid = client.post("/api/groups", json={"name": "Kids"}).json()["id"]
    assert client.patch(f"/api/groups/{gid}", json={"name": "EVERYONE"}).status_code == 409


def test_system_group_cannot_be_edited_deleted_or_given_members(env):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:30")
    everyone = next(g for g in client.get("/api/state").json()["groups"] if g["is_system"])
    assert client.patch(f"/api/groups/{everyone['id']}", json={"name": "X"}).status_code == 400
    assert client.delete(f"/api/groups/{everyone['id']}").status_code == 400
    assert client.post(f"/api/groups/{everyone['id']}/devices/{d}").status_code == 400
    # PATCH device with system group id is silently ignored
    assert client.patch(f"/api/devices/{d}", json={"group_ids": [everyone["id"]]}).status_code == 200
    dev = client.get("/api/state").json()["devices"][0]
    assert dev["group_ids"] == []


def test_deleting_group_drops_its_rules_and_schedules_and_unblocks(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:31")
    gid = client.post("/api/groups", json={"name": "Kids", "device_ids": [d]}).json()["id"]
    client.post(f"/api/groups/{gid}/rule", json={"action": "block"})
    client.post(
        "/api/schedules",
        json={"name": "Bed", "target_type": "group", "target_id": gid, "start_local": "00:00", "end_local": "00:00"},
    )
    assert len(enf.targets) == 1
    assert client.delete(f"/api/groups/{gid}").status_code == 200
    state = client.get("/api/state").json()
    assert state["schedules"] == []
    assert state["devices"][0]["blocked"] is False
    assert enf.targets == []


# ---------------------------------------------------------------- Device lifecycle


def test_deleting_blocked_device_removes_it_from_enforcer(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:40")
    client.post(f"/api/devices/{d}/rule", json={"action": "block"})
    assert [t.device_id for t in enf.targets] == [d]
    assert client.delete(f"/api/devices/{d}").status_code == 200
    assert enf.targets == []


def test_protecting_a_blocked_device_immediately_unblocks_it(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:41")
    client.post(f"/api/devices/{d}/rule", json={"action": "block"})
    assert len(enf.targets) == 1
    client.patch(f"/api/devices/{d}", json={"protected": True})
    assert enf.targets == []
    dev = client.get("/api/state").json()["devices"][0]
    assert dev["blocked"] is False and dev["reason"] == "Protected device"


def test_everyone_pause_skips_protected_devices(env):
    client, enf, _ = env
    a = _dev(client, "aa:bb:cc:00:00:42", "Kid", "192.168.1.42")
    _dev(client, "aa:bb:cc:00:00:43", "Admin", "192.168.1.43", protected=True)
    assert client.post("/api/shortcuts/group/everyone/block").status_code == 200
    assert [t.device_id for t in enf.targets] == [a]


def test_blocked_device_without_ip_is_not_sent_to_enforcer(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:44", ip="")
    client.post(f"/api/devices/{d}/rule", json={"action": "block"})
    assert enf.targets == []
    assert client.get("/api/state").json()["devices"][0]["blocked"] is True


def test_unknown_ids_return_404_not_500(env):
    client, _, _ = env
    assert client.patch("/api/devices/999", json={"name": "x"}).status_code == 404
    assert client.delete("/api/devices/999").status_code == 404
    assert client.post("/api/devices/999/rule", json={"action": "block"}).status_code == 404
    assert client.delete("/api/devices/999/rules").status_code == 404
    assert client.post("/api/groups/999/rule", json={"action": "block"}).status_code == 404
    assert client.delete("/api/groups/999").status_code == 404
    assert client.patch("/api/schedules/999", json={"enabled": False}).status_code == 404
    assert client.delete("/api/schedules/999").status_code == 404


def test_rule_payload_bounds(env):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:45")
    for bad in ({"action": "nuke"}, {"action": "block", "duration_minutes": 0},
                {"action": "block", "duration_minutes": -5},
                {"action": "block", "duration_minutes": 60 * 24 * 31}):
        assert client.post(f"/api/devices/{d}/rule", json=bad).status_code == 422


def test_newest_manual_rule_replaces_previous(env):
    client, enf, app = env
    d = _dev(client, "aa:bb:cc:00:00:46")
    client.post(f"/api/devices/{d}/rule", json={"action": "block"})
    client.post(f"/api/devices/{d}/rule", json={"action": "allow", "duration_minutes": 5})
    with app.state.db.connect() as conn:
        rows = conn.execute("SELECT action FROM rules WHERE source='manual'").fetchall()
    assert [r["action"] for r in rows] == ["allow"]
    assert enf.targets == []


# ---------------------------------------------------------------- Schedules


@pytest.mark.parametrize("tz", ["", "   ", "Not/AZone", "../../etc/passwd", "/abs/path"])
def test_schedule_update_rejects_bad_timezone_without_500(env, tz):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:50")
    sid = client.post(
        "/api/schedules",
        json={"name": "S", "target_type": "device", "target_id": d, "start_local": "21:00", "end_local": "07:00"},
    ).json()["id"]
    res = client.patch(f"/api/schedules/{sid}", json={"tz": tz})
    assert res.status_code == 400, res.text


@pytest.mark.parametrize("tz", ["Not/AZone", "../../etc/passwd", "/abs/path"])
def test_schedule_create_rejects_bad_timezone_without_500(env, tz):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:51")
    res = client.post(
        "/api/schedules",
        json={"name": "S", "target_type": "device", "target_id": d,
              "start_local": "21:00", "end_local": "07:00", "tz": tz},
    )
    assert res.status_code == 400, res.text


@pytest.mark.parametrize("hhmm", ["24:00", "7:00", "07:60", "0700", "07:00:00", "", "ab:cd", "1٣:00"])
def test_schedule_rejects_bad_times(env, hhmm):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:52")
    res = client.post(
        "/api/schedules",
        json={"name": "S", "target_type": "device", "target_id": d, "start_local": hhmm, "end_local": "07:00"},
    )
    assert res.status_code == 400, res.text


def test_schedule_rejects_blank_name_and_bad_days(env):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:53")
    base = {"target_type": "device", "target_id": d, "start_local": "21:00", "end_local": "07:00"}
    assert client.post("/api/schedules", json={**base, "name": "   "}).status_code in (400, 422)
    assert client.post("/api/schedules", json={**base, "name": "S", "days_mask": 0}).status_code == 422
    assert client.post("/api/schedules", json={**base, "name": "S", "days_mask": 128}).status_code == 422
    assert client.post("/api/schedules", json={**base, "name": "S", "target_id": 999}).status_code == 404


def test_deleting_device_removes_its_schedules(env):
    client, _, _ = env
    d = _dev(client, "aa:bb:cc:00:00:54")
    client.post(
        "/api/schedules",
        json={"name": "S", "target_type": "device", "target_id": d, "start_local": "21:00", "end_local": "07:00"},
    )
    client.delete(f"/api/devices/{d}")
    assert client.get("/api/state").json()["schedules"] == []


def _sched(start, end, mask=127, tz="America/Chicago"):
    return ScheduleRecord(1, "S", "group", 1, mask, start, end, tz, True)


def test_overnight_schedule_boundaries_are_half_open():
    tz = "America/Chicago"
    s = _sched("21:00", "07:00")
    from zoneinfo import ZoneInfo

    z = ZoneInfo(tz)
    at = lambda h, m: datetime(2026, 3, 4, h, m, tzinfo=z).astimezone(timezone.utc)  # Wednesday
    assert is_schedule_active(s, at(20, 59)) is False
    assert is_schedule_active(s, at(21, 0)) is True
    assert is_schedule_active(s, at(6, 59)) is True
    assert is_schedule_active(s, at(7, 0)) is False


def test_schedule_end_time_across_spring_forward_gap():
    # 01:00 -> 02:30 on DST start (02:30 doesn't exist on 2026-03-08 in Chicago)
    s = _sched("01:00", "02:30")
    from zoneinfo import ZoneInfo

    now = datetime(2026, 3, 8, 1, 30, tzinfo=ZoneInfo("America/Chicago")).astimezone(timezone.utc)
    assert is_schedule_active(s, now) is True
    ends = schedule_active_ends_at_utc(s, now)
    assert ends is not None and ends > now


def test_same_start_end_schedule_is_all_day_only_on_masked_days():
    from zoneinfo import ZoneInfo

    z = ZoneInfo("America/Chicago")
    s = _sched("00:00", "00:00", mask=1)  # Mondays only
    mon = datetime(2026, 3, 2, 12, 0, tzinfo=z).astimezone(timezone.utc)
    tue = datetime(2026, 3, 3, 12, 0, tzinfo=z).astimezone(timezone.utc)
    assert is_schedule_active(s, mon) is True
    assert is_schedule_active(s, tue) is False


# ---------------------------------------------------------------- Shortcuts & panic


def test_shortcut_names_with_slashes_and_unicode(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:60", "Zoë’s iPad")
    assert client.post("/api/shortcuts/device/zoë’s ipad/block").status_code == 200
    assert [t.device_id for t in enf.targets] == [d]
    assert client.post("/api/shortcuts/device/Nobody/block").status_code == 404
    assert client.post("/api/shortcuts/group/Kids/explode").status_code == 422
    assert client.post("/api/shortcuts/device/zoë’s ipad/block?minutes=0").status_code == 422


def test_shortcut_refuses_to_block_protected_device_by_hostname(env):
    client, enf, _ = env
    _dev(client, "aa:bb:cc:00:00:61", "Dad", protected=True)
    assert client.post("/api/shortcuts/device/dad/block").status_code == 400
    assert enf.targets == []


def test_panic_clears_manual_blocks_and_optionally_schedules(env):
    client, enf, _ = env
    d = _dev(client, "aa:bb:cc:00:00:62")
    client.post(f"/api/devices/{d}/rule", json={"action": "block"})
    client.post(
        "/api/schedules",
        json={"name": "Always", "target_type": "device", "target_id": d, "start_local": "00:00", "end_local": "00:00"},
    )
    r = client.post("/api/panic/release-all").json()
    assert r["cleared_rules"] == 1 and r["disabled_schedules"] == 0
    assert enf.released == 1
    assert len(enf.targets) == 1  # schedule still blocks
    r2 = client.post("/api/panic/release-all", json={"disable_schedules": True}).json()
    assert r2["disabled_schedules"] == 1
    assert enf.targets == []
    # Query-string variant also works
    assert client.post("/api/panic/release-all?disable_schedules=true").status_code == 200


def test_panic_works_with_empty_db(env):
    client, _, _ = env
    assert client.post("/api/panic/release-all").status_code == 200


# ---------------------------------------------------------------- Auth


def test_auth_rejects_wrong_and_empty_tokens(tmp_path: Path):
    cfg = Settings(enforcer="noop", db_path=tmp_path / "a.db", api_token="s3cret")
    with TestClient(create_app(cfg=cfg, start_background=False)) as c:
        for headers, qs in [
            ({}, ""),
            ({"Authorization": "Bearer "}, ""),
            ({"Authorization": "Bearer s3cre"}, ""),
            ({"Authorization": "Basic s3cret"}, ""),
            ({}, "?token="),
            ({}, "?token=S3CRET"),
        ]:
            assert c.get(f"/api/state{qs}", headers=headers).status_code == 401
        assert c.get("/api/state", headers={"Authorization": "bearer s3cret"}).status_code == 200
        # Mutations and panic are protected too
        assert c.post("/api/panic/release-all").status_code == 401
        assert c.post("/api/devices", json={"mac": "aa:bb:cc:00:00:01"}).status_code == 401


# ---------------------------------------------------------------- Stale IP reuse (DHCP)


def test_stale_device_holding_reassigned_ip_does_not_block_new_owner(env):
    """Offline blocked device A last had .50; DHCP has since handed .50 to active device B.

    Poisoning (A.mac, .50) would tell the gateway '.50 is at the blackhole' and cut off B.
    """
    client, enf, app = env
    a = _dev(client, "aa:bb:cc:00:00:70", "Old Tablet", "192.168.1.50")
    b = _dev(client, "aa:bb:cc:00:00:71", "Dad Laptop", "192.168.1.50")
    with app.state.db.connect() as conn:
        conn.execute("UPDATE devices SET active = 0 WHERE id = ?", (a,))
        conn.execute("UPDATE devices SET active = 1 WHERE id = ?", (b,))
    client.post(f"/api/devices/{a}/rule", json={"action": "block"})
    assert all(t.ip != "192.168.1.50" for t in enf.targets), enf.targets


def test_discovery_clears_ip_from_devices_that_no_longer_own_it(tmp_path: Path, monkeypatch):
    from app import discovery
    from app.db import Database
    from app.discovery import DiscoveredDevice

    cfg = Settings(enforcer="noop", db_path=tmp_path / "d.db", gateway_ip=GW)
    db = Database(cfg.db_path)
    db.init()
    monkeypatch.setattr(discovery, "get_local_host_macs", lambda gw: frozenset({"00:00:00:aa:aa:aa"}))
    monkeypatch.setattr(discovery, "get_local_host_ip", lambda gw: "192.168.1.10")
    monkeypatch.setattr(discovery, "lookup_mac_vendor", lambda mac: "")

    scans = [
        [DiscoveredDevice("aa:bb:cc:00:00:70", "192.168.1.50", "tablet")],
        [DiscoveredDevice("aa:bb:cc:00:00:71", "192.168.1.50", "laptop")],
    ]
    for scan in scans:
        monkeypatch.setattr(discovery, "discover_lan_devices", lambda gw, s=scan: (s, "bgw320"))
        discovery.sync_discovered_devices(db, cfg)

    with db.connect() as conn:
        rows = {r["mac"]: r for r in conn.execute("SELECT mac, last_ip, active FROM devices")}
    assert rows["aa:bb:cc:00:00:71"]["last_ip"] == "192.168.1.50"
    assert rows["aa:bb:cc:00:00:70"]["last_ip"] == ""
    assert rows["aa:bb:cc:00:00:70"]["active"] == 0


# ---------------------------------------------------------------- ARP enforcer guards


def _arp_enf():
    from app.enforcers.arp import ArpEnforcer

    enf = ArpEnforcer(gateway_ip=GW)
    enf.gateway_mac = "00:11:22:33:44:01"
    enf.host_ip = "192.168.1.10"
    enf.host_mac = "00:11:22:33:44:02"
    enf._resolved_iface = "eth0"
    return enf


@pytest.mark.parametrize("mac", ["ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb", "33:33:00:00:00:01", "00:00:00:00:00:00"])
def test_arp_enforcer_refuses_broadcast_multicast_and_null_macs(mac):
    enf = _arp_enf()
    assert enf._is_self_or_gateway(BlockedTarget(1, mac, "192.168.1.99")) is True
    enf.sync([BlockedTarget(1, mac, "192.168.1.99")])
    assert enf.status()["active_targets"] == 0


def test_arp_liveness_probe_requires_matching_mac_not_just_ip():
    """A different device answering for the target IP must not count as the target being alive."""
    enf = _arp_enf()

    class Reply:
        hwsrc = "aa:bb:cc:00:00:71"  # some other device now owns .50
        psrc = "192.168.1.50"

    class FakeLayer:
        def __init__(self, **kw):
            pass

        def __truediv__(self, other):
            return self

    enf._scapy = {
        "Ether": FakeLayer,
        "ARP": FakeLayer,
        "srp": lambda *a, **kw: ([(None, Reply())], []),
    }
    target = BlockedTarget(1, "aa:bb:cc:00:00:70", "192.168.1.50", "Old Tablet")
    assert enf._probe_target_alive(target) is False
    Reply.hwsrc = "AA:BB:CC:00:00:70"
    assert enf._probe_target_alive(target) is True


def test_arp_sync_dedupes_targets_sharing_an_ip():
    enf = _arp_enf()
    enf.sync([
        BlockedTarget(1, "aa:bb:cc:00:00:70", "192.168.1.50"),
        BlockedTarget(2, "aa:bb:cc:00:00:71", "192.168.1.50"),
        BlockedTarget(3, "aa:bb:cc:00:00:72", "192.168.1.51"),
    ])
    # Two different MACs claiming one IP is ambiguous: never poison that IP.
    assert sorted(t.ip for t in enf._targets.values()) == ["192.168.1.51"]


def test_arp_sync_unblock_queues_restore_only_for_poisoned():
    enf = _arp_enf()
    t = BlockedTarget(1, "aa:bb:cc:00:00:70", "192.168.1.50")
    enf.sync([t])
    enf._poisoned_macs.add(t.mac)
    enf.sync([])
    assert [p.mac for p in enf._pending_restore] == [t.mac]
    enf._pending_restore.clear()
    t2 = BlockedTarget(2, "aa:bb:cc:00:00:71", "192.168.1.51")
    enf.sync([t2])
    enf.sync([])  # never poisoned (offline) -> no restore frames (avoids flooding)
    assert enf._pending_restore == []


# ---------------------------------------------------------------- blackhole MAC self-cancel


def test_bgw_parser_drops_blackhole_mac():
    from app.discovery import parse_bgw320_devices_html
    from app.enforcers.arp import BLACKHOLE_MAC

    html = f"""
    <table>
      <tr><th>MAC Address</th><td>{BLACKHOLE_MAC.upper()}</td></tr>
      <tr><th>IPv4 Address / Name</th><td>192.168.1.200 / unknown</td></tr>
      <tr><th>Status</th><td>on</td></tr>
    </table>
    <table>
      <tr><th>MAC Address</th><td>aa:bb:cc:00:00:c8</td></tr>
      <tr><th>IPv4 Address / Name</th><td>192.168.1.200 / media-box</td></tr>
      <tr><th>Status</th><td>on</td></tr>
    </table>
    """
    assert [d.mac for d in parse_bgw320_devices_html(html)] == ["aa:bb:cc:00:00:c8"]


def test_merge_drops_blackhole_and_non_unicast_from_every_source():
    from app.discovery import DiscoveredDevice, _merge_discovered_devices
    from app.enforcers.arp import BLACKHOLE_MAC

    bad = [
        DiscoveredDevice(BLACKHOLE_MAC, "192.168.1.200", active=True),
        DiscoveredDevice("ff:ff:ff:ff:ff:ff", "192.168.1.92", active=True),
    ]
    merged = _merge_discovered_devices(bad, bad, bad)
    assert merged == []


def test_paused_device_keeps_its_ip_when_gateway_reports_blackhole_mac(tmp_path: Path, monkeypatch):
    """Regression: a working ARP block made the BGW320 list the paused IP under BLACKHOLE_MAC,
    discovery saved that as an active device, wiped the real device's IP, and the pause
    cancelled itself within one discovery cycle."""
    from app import discovery
    from app.db import Database
    from app.discovery import DiscoveredDevice
    from app.enforcers.arp import BLACKHOLE_MAC

    cfg = Settings(enforcer="noop", db_path=tmp_path / "bh.db", gateway_ip=GW)
    db = Database(cfg.db_path)
    db.init()
    monkeypatch.setattr(discovery, "get_local_host_macs", lambda gw: frozenset({"00:00:00:aa:aa:aa"}))
    monkeypatch.setattr(discovery, "get_local_host_ip", lambda gw: "192.168.1.10")
    monkeypatch.setattr(discovery, "lookup_mac_vendor", lambda mac: "")

    real = "aa:bb:cc:00:00:c8"
    scans = [
        [DiscoveredDevice(real, "192.168.1.200", "media-box", active=True)],
        # Block is live: the router now maps the paused IP to our blackhole MAC.
        [
            DiscoveredDevice(real, "192.168.1.200", "media-box", active=False),
            DiscoveredDevice(BLACKHOLE_MAC, "192.168.1.200", "", "Ethernet", active=True),
        ],
    ]
    for scan in scans:
        monkeypatch.setattr(discovery, "discover_lan_devices", lambda gw, s=scan: (s, "bgw320"))
        discovery.sync_discovered_devices(db, cfg)

    with db.connect() as conn:
        rows = {r["mac"]: r for r in conn.execute("SELECT mac, last_ip FROM devices")}
    assert BLACKHOLE_MAC not in rows
    assert rows[real]["last_ip"] == "192.168.1.200"


def test_sync_purges_existing_blackhole_device_record(tmp_path: Path, monkeypatch):
    from app import discovery
    from app.db import Database
    from app.enforcers.arp import BLACKHOLE_MAC

    cfg = Settings(enforcer="noop", db_path=tmp_path / "purge.db", gateway_ip=GW)
    db = Database(cfg.db_path)
    db.init()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO devices (mac, name, last_ip, active, last_seen) VALUES (?, 'Private Device (00:01)', '192.168.1.200', 1, '2026-01-01T00:00:00Z')",
            (BLACKHOLE_MAC,),
        )
        dev_id = conn.execute("SELECT id FROM devices WHERE mac = ?", (BLACKHOLE_MAC,)).fetchone()["id"]
        conn.execute("INSERT INTO device_groups (device_id, group_id) VALUES (?, 1)", (dev_id,))
    monkeypatch.setattr(discovery, "get_local_host_macs", lambda gw: frozenset({"00:00:00:aa:aa:aa"}))
    monkeypatch.setattr(discovery, "get_local_host_ip", lambda gw: "192.168.1.10")
    monkeypatch.setattr(discovery, "discover_lan_devices", lambda gw: ([], "bgw320"))
    discovery.sync_discovered_devices(db, cfg)

    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM devices WHERE mac = ?", (BLACKHOLE_MAC,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM device_groups WHERE device_id = ?", (dev_id,)).fetchone()[0] == 0


def test_sniffer_logs_when_target_comes_online(caplog):
    import logging

    enf = _arp_enf()
    enf._poison_target = lambda t: None
    target = BlockedTarget(1, "aa:bb:cc:00:00:c8", "192.168.1.200", "media-box")
    enf._targets[target.mac] = target

    class FakeArp:
        op = 1
        hwsrc = "aa:bb:cc:00:00:c8"
        pdst = GW

    class FakePkt:
        def haslayer(self, layer):
            return True

        def __getitem__(self, layer):
            return FakeArp()

    enf._import_scapy = lambda: {"ARP": object}
    with caplog.at_level(logging.INFO, logger="shm.enforcer.arp"):
        enf._handle_sniffed_arp(FakePkt())
        enf._handle_sniffed_arp(FakePkt())
    hits = [r for r in caplog.records if "(sniffed)" in r.getMessage()]
    assert len(hits) == 1
