"""Per-device "is the pause really in effect?" status and blocked-device IP-change tracking."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import discovery
from app.config import Settings
from app.enforcers.base import BaseEnforcer, BlockedTarget
from app.main import create_app

GW = "192.168.1.254"
MAC = "aa:bb:cc:00:00:c8"


# ---------------------------------------------------------------- ARP enforcer helpers


def _arp_enf():
    from app.enforcers.arp import ArpEnforcer

    enf = ArpEnforcer(gateway_ip=GW)
    enf.gateway_mac = "00:11:22:33:44:01"
    enf.host_ip = "192.168.1.10"
    enf.host_mac = "00:11:22:33:44:02"
    enf._resolved_iface = "eth0"
    enf._import_scapy = lambda: {"ARP": object}
    enf.poisoned: list[BlockedTarget] = []
    enf._poison_target = lambda t: enf.poisoned.append(t)
    return enf


def _arp_pkt(hwsrc: str, psrc: str, op: int = 1, pdst: str = GW):
    class FakeArp:
        pass

    arp = FakeArp()
    arp.op, arp.hwsrc, arp.psrc, arp.pdst = op, hwsrc, psrc, pdst

    class FakePkt:
        def haslayer(self, layer):
            return True

        def __getitem__(self, layer):
            return arp

    return FakePkt()


# ---------------------------------------------------------------- IP-change tracking


def test_sniffer_follows_blocked_device_to_new_ip_and_reports_it():
    enf = _arp_enf()
    seen = []
    enf.on_ip_change = lambda *args: seen.append(args)
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "media-box")])

    enf._handle_sniffed_arp(_arp_pkt(MAC, "192.168.1.201"))

    assert enf._targets[MAC].ip == "192.168.1.201"
    assert enf.poisoned[-1].ip == "192.168.1.201"
    assert seen == [(7, MAC, "192.168.1.200", "192.168.1.201")]
    assert enf.target_status()[7]["ip"] == "192.168.1.201"


@pytest.mark.parametrize(
    "psrc",
    [
        "0.0.0.0",          # DHCP duplicate-address probe, not a real claim
        GW,                 # never blackhole the gateway
        "192.168.1.10",     # the host PC
        "10.0.0.5",         # outside the LAN
        "192.168.1.255",    # broadcast
        "169.254.3.4",      # link-local
        "not-an-ip",
    ],
)
def test_sniffer_ignores_unsafe_new_ips(psrc):
    enf = _arp_enf()
    seen = []
    enf.on_ip_change = lambda *args: seen.append(args)
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "media-box")])

    enf._handle_sniffed_arp(_arp_pkt(MAC, psrc))

    assert enf._targets[MAC].ip == "192.168.1.200"
    assert seen == []


def test_sniffer_will_not_move_onto_another_blocked_targets_ip():
    enf = _arp_enf()
    other = "aa:bb:cc:00:00:c9"
    enf.sync(
        [
            BlockedTarget(7, MAC, "192.168.1.200", "a"),
            BlockedTarget(8, other, "192.168.1.201", "b"),
        ]
    )
    enf._handle_sniffed_arp(_arp_pkt(MAC, "192.168.1.201"))
    assert enf._targets[MAC].ip == "192.168.1.200"


def test_sync_keeps_following_device_until_db_catches_up():
    enf = _arp_enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "m")])
    enf._handle_sniffed_arp(_arp_pkt(MAC, "192.168.1.201"))

    # Reconciler still has the old IP from the DB: keep the new one.
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "m")])
    assert enf._targets[MAC].ip == "192.168.1.201"

    # DB caught up: override is dropped.
    enf.sync([BlockedTarget(7, MAC, "192.168.1.201", "m")])
    assert enf._targets[MAC].ip == "192.168.1.201"
    assert MAC not in enf._ip_overrides

    # Discovery later finds it somewhere else entirely: trust the DB.
    enf.sync([BlockedTarget(7, MAC, "192.168.1.202", "m")])
    assert enf._targets[MAC].ip == "192.168.1.202"


def test_unblock_clears_ip_override():
    enf = _arp_enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "m")])
    enf._handle_sniffed_arp(_arp_pkt(MAC, "192.168.1.201"))
    enf.sync([])
    assert enf._ip_overrides == {}
    # Re-pausing later with the DB IP starts clean.
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "m")])
    assert enf._targets[MAC].ip == "192.168.1.200"


def test_arp_target_status_waiting_then_blocking():
    import time

    from app.enforcers.arp import ArpEnforcer

    enf = _arp_enf()
    enf._poison_target = ArpEnforcer._poison_target.__get__(enf)  # real bookkeeping
    enf._import_scapy = lambda: {
        "Ether": lambda **kw: _Frame(),
        "ARP": lambda **kw: _Frame(),
        "sendp": lambda *a, **kw: None,
    }
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "m")])
    assert enf.target_status()[7]["state"] == "waiting"

    enf._alive_until[MAC] = time.monotonic() + 60
    enf._poison_target(enf._targets[MAC])
    assert enf.target_status()[7]["state"] == "blocking"


class _Frame:
    def __truediv__(self, other):
        return self


# ---------------------------------------------------------------- router confirmation


def test_fetch_bgw_records_blackholed_ips_and_hides_them(monkeypatch):
    from app.enforcers.arp import BLACKHOLE_MAC

    html = f"""
    <table>
      <tr><th>MAC Address</th><td>{BLACKHOLE_MAC}</td></tr>
      <tr><th>IPv4 Address / Name</th><td>192.168.1.200 / unknown</td></tr>
      <tr><th>Status</th><td>on</td></tr>
    </table>
    <table>
      <tr><th>MAC Address</th><td>{BLACKHOLE_MAC}</td></tr>
      <tr><th>IPv4 Address / Name</th><td>192.168.1.150 / unknown</td></tr>
      <tr><th>Status</th><td>off</td></tr>
    </table>
    <table>
      <tr><th>MAC Address</th><td>{MAC}</td></tr>
      <tr><th>IPv4 Address / Name</th><td>192.168.1.200 / media-box</td></tr>
      <tr><th>Status</th><td>on</td></tr>
    </table>
    """

    class Resp:
        text = html

        def raise_for_status(self):
            pass

    monkeypatch.setattr(discovery.httpx, "get", lambda *a, **kw: Resp())
    devs = discovery.fetch_bgw320_devices(GW)
    assert [d.mac for d in devs] == [MAC]
    # Only entries the router shows as "on" count as confirmation.
    assert discovery.get_gateway_blackholed_ips() == frozenset({"192.168.1.200"})


def test_gateway_confirmation_expires(monkeypatch):
    discovery.record_gateway_blackholed_ips(frozenset({"192.168.1.200"}))
    assert discovery.get_gateway_blackholed_ips() == frozenset({"192.168.1.200"})
    assert discovery.get_gateway_blackholed_ips(max_age=-1) == frozenset()


# ---------------------------------------------------------------- reconciler + API


class StatusEnforcer(BaseEnforcer):
    """Fake enforcer whose per-target state the test controls."""

    name = "status"

    def __init__(self) -> None:
        self.targets: list[BlockedTarget] = []
        self.state: dict[int, str] = {}

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def sync(self, targets):
        self.targets = list(targets)

    def release_all(self) -> None:
        self.targets = []

    def target_status(self):
        return {
            t.device_id: {"state": self.state.get(t.device_id, "waiting"), "ip": t.ip}
            for t in self.targets
        }


@pytest.fixture()
def env(tmp_path: Path):
    discovery.record_gateway_blackholed_ips(frozenset())
    enf = StatusEnforcer()
    cfg = Settings(enforcer="noop", db_path=tmp_path / "st.db", api_token="", gateway_ip=GW)
    app = create_app(cfg=cfg, enforcer=enf, start_background=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, enf, app
    discovery.record_gateway_blackholed_ips(frozenset())


def _dev(client, mac, ip, name="Dev"):
    res = client.post("/api/devices", json={"mac": mac, "name": name, "last_ip": ip})
    assert res.status_code == 201, res.text
    return res.json()["id"]


def _enforcement(client, device_id):
    data = client.get("/api/state").json()
    return next(d for d in data["devices"] if d["id"] == device_id)["enforcement"]


def _pause(client, app, device_id):
    assert client.post(f"/api/devices/{device_id}/rule", json={"action": "block"}).status_code == 200
    app.state.reconciler.reconcile_once()


def test_unpaused_device_has_no_enforcement_status(env):
    client, _, _ = env
    dev = _dev(client, MAC, "192.168.1.200")
    assert _enforcement(client, dev) is None


def test_status_waiting_blocking_and_router_confirmed(env):
    client, enf, app = env
    dev = _dev(client, MAC, "192.168.1.200")
    _pause(client, app, dev)
    assert _enforcement(client, dev) == {"code": "waiting", "ip": "192.168.1.200"}

    enf.state[dev] = "blocking"
    assert _enforcement(client, dev)["code"] == "blocking"

    discovery.record_gateway_blackholed_ips(frozenset({"192.168.1.200"}))
    assert _enforcement(client, dev)["code"] == "confirmed"


def test_status_no_ip(env):
    client, enf, app = env
    dev = _dev(client, MAC, "")
    _pause(client, app, dev)
    assert _enforcement(client, dev)["code"] == "no_ip"
    assert enf.targets == []


def test_status_ip_conflict(env):
    client, enf, app = env
    a = _dev(client, MAC, "192.168.1.200", "a")
    _dev(client, "aa:bb:cc:00:00:c9", "192.168.1.200", "b")
    with app.state.db.connect() as conn:
        conn.execute("UPDATE devices SET active = 1")
    _pause(client, app, a)
    assert _enforcement(client, a) == {"code": "ip_conflict", "ip": "192.168.1.200"}
    assert enf.targets == []


def test_status_pending_when_enforcer_dropped_target(env):
    client, enf, app = env
    dev = _dev(client, MAC, "192.168.1.200")
    _pause(client, app, dev)
    enf.targets = []  # e.g. enforcer refused it
    assert _enforcement(client, dev)["code"] == "pending"


def test_status_dry_run_with_noop_enforcer(tmp_path: Path):
    cfg = Settings(enforcer="noop", db_path=tmp_path / "dry.db", api_token="", gateway_ip=GW)
    app = create_app(cfg=cfg, start_background=False)
    with TestClient(app) as client:
        dev = _dev(client, MAC, "192.168.1.200")
        _pause(client, app, dev)
        assert _enforcement(client, dev)["code"] == "dry_run"


def test_reconciler_records_enforcer_ip_change_in_db(env):
    client, enf, app = env
    dev = _dev(client, MAC, "192.168.1.200", "a")
    stale = _dev(client, "aa:bb:cc:00:00:c9", "192.168.1.201", "old-owner")

    enf.on_ip_change(dev, MAC, "192.168.1.200", "192.168.1.201")

    with app.state.db.connect() as conn:
        rows = {r["id"]: dict(r) for r in conn.execute("SELECT id, last_ip, active FROM devices")}
        audit = conn.execute("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert rows[dev]["last_ip"] == "192.168.1.201"
    assert rows[dev]["active"] == 1
    assert rows[stale]["last_ip"] == ""
    assert audit["action"] == "ip_change"


def test_reconciler_ignores_ip_change_for_mismatched_mac(env):
    client, enf, app = env
    dev = _dev(client, MAC, "192.168.1.200")
    other = _dev(client, "aa:bb:cc:00:00:c9", "192.168.1.201", "other")
    enf.on_ip_change(dev, "aa:bb:cc:00:00:ff", "192.168.1.200", "192.168.1.201")
    with app.state.db.connect() as conn:
        rows = {r["id"]: r["last_ip"] for r in conn.execute("SELECT id, last_ip FROM devices")}
    assert rows[dev] == "192.168.1.200"
    assert rows[other] == "192.168.1.201"
