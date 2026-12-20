"""ARP enforcer liveness: sticky online state, batched unicast probes, router-side grace, bursts.

Regression for pauses that "took a while": one late probe reply from a dozing Wi-Fi tablet
used to stop blocking it entirely, so it kept streaming until it happened to ARP again.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import discovery
from app.config import Settings
from app.enforcers import arp as arp_mod
from app.enforcers.arp import BLACKHOLE_MAC, ArpEnforcer
from app.enforcers.base import BaseEnforcer, BlockedTarget
from app.main import create_app

GW = "192.168.1.254"
GW_MAC = "00:11:22:33:44:01"
MAC = "aa:bb:cc:00:00:c8"
MAC2 = "aa:bb:cc:00:00:c9"
T0 = 10_000.0


class _Layer:
    def __init__(self, **kw):
        self.kw = kw

    def __truediv__(self, other):
        return (self.kw, other.kw)


def _enf(answer_macs=(), srp_calls=None, sent=None):
    enf = ArpEnforcer(gateway_ip=GW)
    enf.gateway_mac = GW_MAC
    enf.host_ip = "192.168.1.10"
    enf.host_mac = "00:11:22:33:44:02"
    enf._resolved_iface = "eth0"

    class Reply:
        def __init__(self, hwsrc):
            self.hwsrc = hwsrc

    def fake_srp(pkts, **kw):
        if srp_calls is not None:
            srp_calls.append((pkts, kw))
        return [(None, Reply(m)) for m in answer_macs], []

    enf._scapy = {
        "Ether": _Layer,
        "ARP": _Layer,
        "srp": fake_srp,
        "sendp": lambda frames, **kw: (sent if sent is not None else []).append(list(frames)),
    }
    return enf


def _miss_probe(enf, mac, now):
    enf._apply_probe_results([enf._targets[mac]], set(), now)


# ---------------------------------------------------------------- probing


def test_probe_batches_all_targets_in_one_call_with_unicast_and_broadcast():
    calls = []
    enf = _enf(answer_macs=["AA:BB:CC:00:00:C8", "aa:bb:cc:00:00:99"], srp_calls=calls)
    targets = [BlockedTarget(1, MAC, "192.168.1.200"), BlockedTarget(2, MAC2, "192.168.1.201")]

    seen = enf._probe_targets_alive(targets)

    assert seen == {MAC}  # a reply from an unrelated MAC is ignored
    assert len(calls) == 1
    pkts, kw = calls[0]
    assert kw["timeout"] == arp_mod.PROBE_TIMEOUT
    dsts = [(eth["dst"], a["pdst"]) for eth, a in pkts]
    assert dsts == [
        (MAC, "192.168.1.200"),
        ("ff:ff:ff:ff:ff:ff", "192.168.1.200"),
        (MAC2, "192.168.1.201"),
        ("ff:ff:ff:ff:ff:ff", "192.168.1.201"),
    ]
    # Probes are plain who-has requests, never poison.
    assert all(a.get("op", 1) == 1 for _, a in pkts)


def test_probe_with_no_targets_does_not_touch_the_wire():
    calls = []
    enf = _enf(srp_calls=calls)
    assert enf._probe_targets_alive([]) == set()
    assert calls == []


# ---------------------------------------------------------------- sticky liveness


def test_one_missed_probe_does_not_stop_blocking():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", "tablet")])
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0)

    for i in range(arp_mod.MISSES_BEFORE_OFFLINE - 1):
        _miss_probe(enf, MAC, T0 + 20 + i * 5)
        full, router_only, _ = enf._poison_plan(T0 + 21 + i * 5)
        assert [t.mac for t in full] == [MAC], "still poisoned on both sides"

    _miss_probe(enf, MAC, T0 + 40)
    full, router_only, _ = enf._poison_plan(T0 + 41)
    assert full == []  # stops poisoning the (maybe offline) device itself: no flooding
    assert [t.mac for t in router_only] == [MAC]  # but the router stays poisoned


def test_answering_again_resets_missed_count():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200")])
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0)
    for i in range(arp_mod.MISSES_BEFORE_OFFLINE - 1):
        _miss_probe(enf, MAC, T0 + 1 + i)
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0 + 10)
    assert MAC not in enf._missed_probes
    _miss_probe(enf, MAC, T0 + 11)
    assert [t.mac for t in enf._poison_plan(T0 + 12)[0]] == [MAC]


def test_router_side_grace_expires():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200")])
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0)
    for i in range(arp_mod.MISSES_BEFORE_OFFLINE):
        _miss_probe(enf, MAC, T0 + 1 + i)
    late = T0 + arp_mod.ALIVE_TTL_SECONDS + arp_mod.GATEWAY_GRACE_SECONDS + 1
    assert enf._poison_plan(late)[:2] == ([], [])


def test_never_seen_device_is_not_poisoned_at_all():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=False)])
    assert enf._poison_plan(T0)[:2] == ([], [])


def test_due_probes_retry_quickly_after_a_miss():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200")])
    assert [t.mac for t in enf._due_probes(T0)] == [MAC]  # new target: probe at once
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0)
    assert enf._due_probes(T0 + 5) == []  # alive and answering: wait the long interval
    assert [t.mac for t in enf._due_probes(T0 + arp_mod.ALIVE_REPROBE_INTERVAL)] == [MAC]
    _miss_probe(enf, MAC, T0 + arp_mod.ALIVE_REPROBE_INTERVAL)
    assert [t.mac for t in enf._due_probes(T0 + arp_mod.ALIVE_REPROBE_INTERVAL + 5)] == [MAC]


def test_probe_result_for_target_unpaused_mid_probe_is_ignored():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200")])
    probed = [enf._targets[MAC]]
    enf.sync([])
    enf._apply_probe_results(probed, {MAC}, T0)
    assert MAC not in enf._alive_until
    assert enf._poison_plan(T0)[:2] == ([], [])


# ---------------------------------------------------------------- immediate router cut + bursts


def test_recently_active_target_gets_router_side_cut_before_probe_answers():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    import time

    full, router_only, _ = enf._poison_plan(time.monotonic())
    assert full == []
    assert [t.mac for t in router_only] == [MAC]


def test_newly_online_target_bursts_then_settles():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200")])
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0)
    assert enf._poison_plan(T0 + 1)[2] is True
    assert enf._poison_plan(T0 + arp_mod.BURST_SECONDS + 0.1)[2] is False
    # Staying online does not restart the burst.
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0 + 20)
    assert enf._poison_plan(T0 + 20.1)[2] is False


def test_gateway_side_poison_sends_only_the_router_frame():
    sent = []
    enf = _enf(sent=sent)
    enf._poison_gateway_side(BlockedTarget(7, MAC, "192.168.1.200"))
    assert len(sent) == 1 and len(sent[0]) == 1
    eth, a = sent[0][0]
    assert eth["dst"] == GW_MAC and eth["src"] == BLACKHOLE_MAC
    assert a["psrc"] == "192.168.1.200" and a["hwsrc"] == BLACKHOLE_MAC


def test_gateway_side_poison_still_refuses_protected_targets():
    sent = []
    enf = _enf(sent=sent)
    enf._poison_gateway_side(BlockedTarget(1, GW_MAC, GW))
    enf._poison_gateway_side(BlockedTarget(2, "ff:ff:ff:ff:ff:ff", "192.168.1.50"))
    assert sent == []


def test_sniffed_router_who_has_for_sleeping_target_poisons_router_only():
    sent = []
    enf = _enf(sent=sent)
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    class Arp:
        op, hwsrc, psrc, pdst = 1, GW_MAC, GW, "192.168.1.200"

    class Pkt:
        def haslayer(self, layer):
            return True

        def __getitem__(self, layer):
            return Arp()

    enf._handle_sniffed_arp(Pkt())
    assert len(sent) == 1 and len(sent[0]) == 1
    assert sent[0][0][0]["dst"] == GW_MAC


def test_unpause_and_release_all_clear_liveness_state():
    enf = _enf()
    enf._restore_target = lambda t, count=5: None
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, T0)
    _miss_probe(enf, MAC, T0 + 1)
    enf.sync([])
    assert not enf._grace_until and not enf._burst_until and not enf._missed_probes

    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    enf.release_all()
    assert not enf._grace_until and not enf._burst_until and not enf._missed_probes


def test_target_status_reports_router_only_block_as_blocking():
    import time

    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    assert enf.target_status()[7]["state"] == "waiting"  # nothing sent yet
    enf._poison_gateway_side(enf._targets[MAC])
    st = enf.target_status()[7]
    assert st["state"] == "blocking" and st["router_only"] is True
    enf._apply_probe_results([enf._targets[MAC]], {MAC}, time.monotonic())
    assert enf.target_status()[7]["router_only"] is False


def test_sync_preserves_recently_active_through_ip_override():
    enf = _enf()
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    enf._ip_overrides[MAC] = ("192.168.1.200", "192.168.1.201")
    enf.sync([BlockedTarget(7, MAC, "192.168.1.200", recently_active=True)])
    assert enf._targets[MAC].ip == "192.168.1.201"
    assert enf._targets[MAC].recently_active is True


# ---------------------------------------------------------------- reconciler passes `active`


class _CaptureEnforcer(BaseEnforcer):
    name = "capture"

    def __init__(self):
        self.targets: list[BlockedTarget] = []

    def start(self):
        pass

    def stop(self):
        pass

    def sync(self, targets):
        self.targets = list(targets)

    def release_all(self):
        self.targets = []


@pytest.fixture()
def env(tmp_path: Path):
    discovery.record_gateway_blackholed_ips(frozenset())
    enf = _CaptureEnforcer()
    cfg = Settings(enforcer="noop", db_path=tmp_path / "lv.db", api_token="", gateway_ip=GW)
    app = create_app(cfg=cfg, enforcer=enf, start_background=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, enf, app


@pytest.mark.parametrize("active", [0, 1])
def test_reconciler_marks_router_listed_devices_recently_active(env, active):
    client, enf, app = env
    res = client.post("/api/devices", json={"mac": MAC, "name": "Tab", "last_ip": "192.168.1.200"})
    dev = res.json()["id"]
    rec = app.state.reconciler
    with rec.db.connect() as conn:
        conn.execute("UPDATE devices SET active = ? WHERE id = ?", (active, dev))
    assert client.post(f"/api/devices/{dev}/rule", json={"action": "block"}).status_code == 200
    rec.reconcile_once()
    assert [t.recently_active for t in enf.targets] == [bool(active)]
