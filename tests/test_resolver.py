from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.discovery import (
    clean_connection_type,
    is_generic_device_name,
    is_randomized_mac,
    parse_bgw320_devices_html,
    parse_os_arp_table,
    pick_friendly_name,
)
from app.resolver import (
    DeviceRecord,
    GroupRecord,
    RuleRecord,
    ScheduleRecord,
    is_schedule_active,
    resolve_all_devices,
)


def _utc(year: int, month: int, day: int, hour: int, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


def _base_fixtures():
    everyone = GroupRecord(id=1, name="Everyone", is_system=True)
    kids = GroupRecord(id=2, name="Kids", is_system=False)
    living = GroupRecord(id=3, name="Living Room", is_system=False)

    ipad = DeviceRecord(
        id=10, mac="aa:bb:cc:dd:ee:01", name="Kids iPad", last_ip="192.168.1.50", protected=False, group_ids=(2, 3)
    )
    laptop = DeviceRecord(
        id=11, mac="aa:bb:cc:dd:ee:02", name="School Laptop", last_ip="192.168.1.51", protected=False, group_ids=(2,)
    )
    solo = DeviceRecord(
        id=12, mac="aa:bb:cc:dd:ee:03", name="Guest Phone", last_ip="192.168.1.52", protected=False, group_ids=()
    )
    admin_phone = DeviceRecord(
        id=13, mac="aa:bb:cc:dd:ee:99", name="Admin iPhone", last_ip="192.168.1.20", protected=True, group_ids=(2,)
    )
    return [ipad, laptop, solo, admin_phone], [everyone, kids, living]


def test_default_allows_all_devices():
    devices, groups = _base_fixtures()
    res = resolve_all_devices(devices, groups, [], [], _utc(2026, 12, 12, 18, 0))
    assert all(not st.blocked for st in res.values())
    assert res[13].source == "protected"
    assert res[10].source == "default"


def test_protected_never_blocked_even_by_device_or_everyone_rule():
    devices, groups = _base_fixtures()
    now = _utc(2026, 12, 12, 18, 0)
    rules = [
        RuleRecord(1, "group", 1, "block", "manual", now - timedelta(minutes=5), None, now),
        RuleRecord(2, "device", 13, "block", "manual", now - timedelta(minutes=1), None, now),
    ]
    res = resolve_all_devices(devices, groups, rules, [], now)
    assert res[13].blocked is False
    assert res[13].source == "protected"
    # Everyone blocks all non-protected devices (even unassigned solo device)
    assert res[10].blocked is True
    assert res[11].blocked is True
    assert res[12].blocked is True


def test_device_manual_block_kills_one_device_without_touching_group():
    devices, groups = _base_fixtures()
    now = _utc(2026, 12, 12, 18, 0)
    rules = [
        RuleRecord(1, "device", 10, "block", "manual", now - timedelta(minutes=1), now + timedelta(minutes=30), now)
    ]
    res = resolve_all_devices(devices, groups, rules, [], now)
    assert res[10].blocked is True
    assert res[10].source == "device_manual"
    assert res[11].blocked is False


def test_device_manual_allow_exempts_one_device_in_paused_group():
    devices, groups = _base_fixtures()
    now = _utc(2026, 12, 12, 18, 0)
    rules = [
        RuleRecord(1, "group", 2, "block", "manual", now - timedelta(minutes=10), None, now - timedelta(minutes=10)),
        RuleRecord(2, "device", 11, "allow", "manual", now - timedelta(minutes=2), now + timedelta(minutes=60), now),
    ]
    res = resolve_all_devices(devices, groups, rules, [], now)
    assert res[10].blocked is True
    assert res[11].blocked is False
    assert res[11].source == "device_manual"


def test_overlapping_groups_block_wins():
    devices, groups = _base_fixtures()
    now = _utc(2026, 12, 12, 18, 0)
    # iPad is in both Kids (2) and Living Room (3). Kids is blocked, Living Room is explicitly allowed.
    rules = [
        RuleRecord(1, "group", 2, "block", "manual", now - timedelta(minutes=10), None, now - timedelta(minutes=10)),
        RuleRecord(2, "group", 3, "allow", "manual", now - timedelta(minutes=1), None, now),
    ]
    res = resolve_all_devices(devices, groups, rules, [], now)
    assert res[10].blocked is True
    assert "Kids" in res[10].reason


def test_group_manual_allow_overrides_group_schedule():
    devices, groups = _base_fixtures()
    # 2026-12-12 is Saturday; 21:30 America/Chicago (CST, UTC-6) = 2026-12-13 03:30 UTC
    now = _utc(2026, 12, 13, 3, 30)
    bedtime = ScheduleRecord(
        id=1,
        name="Bedtime",
        target_type="group",
        target_id=2,
        days_mask=127,
        start_local="21:00",
        end_local="07:00",
        tz="America/Chicago",
        enabled=True,
    )
    # Without override, bedtime blocks Kids
    res_before = resolve_all_devices(devices, groups, [], [bedtime], now)
    assert res_before[10].blocked is True
    assert res_before[10].source == "group_schedule"

    # With temporary group allow override until 22:00 local, Kids are allowed
    allow_override = RuleRecord(
        id=5,
        target_type="group",
        target_id=2,
        action="allow",
        source="manual",
        starts_at=now - timedelta(minutes=5),
        ends_at=now + timedelta(minutes=30),
        created_at=now - timedelta(minutes=5),
    )
    res_after = resolve_all_devices(devices, groups, [allow_override], [bedtime], now)
    assert res_after[10].blocked is False
    assert res_after[10].source == "group_manual"


def test_expired_rule_is_ignored():
    devices, groups = _base_fixtures()
    now = _utc(2026, 12, 12, 19, 0)
    expired = RuleRecord(
        id=1,
        target_type="device",
        target_id=10,
        action="block",
        source="manual",
        starts_at=now - timedelta(hours=2),
        ends_at=now - timedelta(minutes=1),
        created_at=now - timedelta(hours=2),
    )
    res = resolve_all_devices(devices, groups, [expired], [], now)
    assert res[10].blocked is False


def test_overnight_weekday_schedule_wraps_into_saturday_morning():
    # Mon-Fri mask = 31 (bits 0..4)
    sched = ScheduleRecord(
        id=1,
        name="School Night",
        target_type="group",
        target_id=2,
        days_mask=31,
        start_local="21:00",
        end_local="07:00",
        tz="America/Chicago",
        enabled=True,
    )
    # Friday 2026-12-11 21:30 CST = Saturday 2026-12-12 03:30 UTC -> active
    assert is_schedule_active(sched, _utc(2026, 12, 12, 3, 30)) is True
    # Saturday 2026-12-12 06:30 CST = Saturday 2026-12-12 12:30 UTC -> still active from Friday night
    assert is_schedule_active(sched, _utc(2026, 12, 12, 12, 30)) is True
    # Saturday 2026-12-12 07:00 CST = Saturday 2026-12-12 13:00 UTC -> ended
    assert is_schedule_active(sched, _utc(2026, 12, 12, 13, 0)) is False
    # Saturday 2026-12-12 22:00 CST = Sunday 2026-12-13 04:00 UTC -> NOT active (Saturday not in mask)
    assert is_schedule_active(sched, _utc(2026, 12, 13, 4, 0)) is False


def test_schedule_respects_dst_transitions():
    # America/Chicago springs forward on 2026-03-08 (CST UTC-6 -> CDT UTC-5)
    sched = ScheduleRecord(
        id=1,
        name="Evening",
        target_type="group",
        target_id=2,
        days_mask=127,
        start_local="21:00",
        end_local="23:00",
        tz="America/Chicago",
        enabled=True,
    )
    # Before DST: 2026-03-07 21:00 CST = 2026-03-08 03:00 UTC
    assert is_schedule_active(sched, _utc(2026, 3, 8, 2, 59)) is False
    assert is_schedule_active(sched, _utc(2026, 3, 8, 3, 0)) is True
    # After DST: 2026-03-08 21:00 CDT = 2026-03-09 02:00 UTC
    assert is_schedule_active(sched, _utc(2026, 3, 9, 1, 59)) is False
    assert is_schedule_active(sched, _utc(2026, 3, 9, 2, 0)) is True


def test_parse_bgw320_vertical_and_horizontal_html():
    vertical_html = """
    <html><body>
      <table>
        <tr><th>MAC Address</th><td>AA:BB:CC:11:22:33</td></tr>
        <tr><th>IPv4 Address / Name</th><td>192.168.1.82 / kids-ipad</td></tr>
        <tr><th>Status</th><td>on</td></tr>
        <tr><th>Connection Type</th><td>Wi-Fi 5GHz</td></tr>
      </table>
      <table>
        <tr><th>MAC Address</th><td>aa-bb-cc-44-55-66</td></tr>
        <tr><th>IPv4 Address / Name</th><td>192.168.1.90 / living-tv</td></tr>
        <tr><th>Status</th><td>off</td></tr>
        <tr><th>Connection Type</th><td>1000Mbps	fullduplex</td></tr>
      </table>
    </body></html>
    """
    devs = parse_bgw320_devices_html(vertical_html)
    by_mac = {d.mac: d for d in devs}
    assert "aa:bb:cc:11:22:33" in by_mac
    assert by_mac["aa:bb:cc:11:22:33"].ip == "192.168.1.82"
    assert by_mac["aa:bb:cc:11:22:33"].hostname == "kids-ipad"
    assert by_mac["aa:bb:cc:11:22:33"].active is True
    assert by_mac["aa:bb:cc:44:55:66"].active is False
    assert by_mac["aa:bb:cc:44:55:66"].connection_type == "Ethernet (1G)"

    horizontal_html = """
    <table>
      <tr><th>MAC Address</th><th>IPv4 Address</th><th>Name</th><th>Status</th></tr>
      <tr><td>11:22:33:44:55:66</td><td>192.168.1.77</td><td>switch</td><td>Active</td></tr>
    </table>
    """
    devs2 = parse_bgw320_devices_html(horizontal_html)
    assert len(devs2) == 1
    assert devs2[0].mac == "11:22:33:44:55:66"
    assert devs2[0].ip == "192.168.1.77"
    assert devs2[0].hostname == "switch"


def test_parse_windows_arp_table():
    sample = """
Interface: 192.168.1.10 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.254         10-20-30-40-50-60     dynamic
  192.168.1.82          aa-bb-cc-dd-ee-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
    devs = parse_os_arp_table(sample)
    macs = {d.mac: d.ip for d in devs}
    assert macs == {
        "10:20:30:40:50:60": "192.168.1.254",
        "aa:bb:cc:dd:ee:01": "192.168.1.82",
    }


def test_vendor_and_friendly_name_helpers():
    assert is_randomized_mac("02:11:22:33:44:55") is True
    assert is_randomized_mac("00:11:22:33:44:55") is False

    assert is_generic_device_name("Linux") is True
    assert is_generic_device_name("unknown001122334455") is True
    assert is_generic_device_name("deadbeef0123456789abcdef01234567") is True
    assert is_generic_device_name("Living Room Console") is False

    assert clean_connection_type("Wi-Fi 5 GHz Radio-2 Type: Home Name: ExampleSSID") == "Wi-Fi 5 GHz"
    assert clean_connection_type("Wi-Fi 2.4 GHz Type: Home Name: ExampleSSID") == "Wi-Fi 2.4 GHz"
    assert clean_connection_type("1000Mbps\tfullduplex") == "Ethernet (1G)"

    assert (
        pick_friendly_name("Linux", "Amazon", "00:11:22:33:aa:bb", "192.168.1.50", "192.168.1.254", False)
        == "Amazon (AA:BB)"
    )
    assert (
        pick_friendly_name("Living Room Console", "Nintendo", "00:11:22:33:cc:dd", "192.168.1.51", "192.168.1.254", False)
        == "Living Room Console"
    )
    assert (
        pick_friendly_name("unknown02112233eeff", "Private MAC", "02:11:22:33:ee:ff", "", "192.168.1.254", False)
        == "Private Device (EE:FF)"
    )


def test_arp_enforcer_uses_blackhole_mac_and_guards_host_and_gateway():
    from app.enforcers.arp import BLACKHOLE_MAC, ArpEnforcer
    from app.enforcers.base import BlockedTarget

    enf = ArpEnforcer(gateway_ip="192.168.1.254")
    enf.gateway_mac = "00:11:22:33:44:01"
    enf.host_ip = "192.168.1.10"
    enf.host_mac = "00:11:22:33:44:02"
    enf._resolved_iface = "eth0"

    assert enf._is_self_or_gateway(BlockedTarget(1, "00:11:22:33:44:01", "192.168.1.254")) is True
    assert enf._is_self_or_gateway(BlockedTarget(2, "00:11:22:33:44:02", "192.168.1.10")) is True
    assert enf._is_self_or_gateway(BlockedTarget(3, BLACKHOLE_MAC, "192.168.1.99")) is True
    assert enf._is_self_or_gateway(BlockedTarget(4, "00:11:22:33:44:99", "192.168.1.99")) is False

    sent = []

    class FakeLayer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __truediv__(self, other):
            return (self.kwargs, other.kwargs)

    enf._scapy = {
        "Ether": lambda **kw: FakeLayer(**kw),
        "ARP": lambda **kw: FakeLayer(**kw),
        "sendp": lambda pkts, **kw: sent.extend(pkts),
    }

    enf._poison_target(BlockedTarget(4, "00:11:22:33:44:99", "192.168.1.99", "Test"))
    assert len(sent) == 2
    for eth_kw, arp_kw in sent:
        assert eth_kw["src"] == BLACKHOLE_MAC
        assert arp_kw["hwsrc"] == BLACKHOLE_MAC
        assert arp_kw["hwsrc"] != enf.host_mac
