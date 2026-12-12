#!/usr/bin/env python3
"""Standalone Phase 0 smoke test: bidirectional ARP pause against ONE LAN device.

Run from an Administrator PowerShell on native Windows (with Npcap installed):
    python scripts/test_arp_block.py --ip 192.168.1.XXX --mac aa:bb:cc:dd:ee:ff

Press Ctrl+C at any time (or wait for --duration seconds) to send real ARP
restoration frames and return the device to normal connectivity.
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import normalize_mac
from app.enforcers.arp import ArpEnforcer
from app.enforcers.base import BlockedTarget


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    parser = argparse.ArgumentParser(
        description="5-minute single-device ARP smoke test with automatic ARP restore on exit."
    )
    parser.add_argument("--ip", required=True, help="Target device LAN IPv4 (e.g. 192.168.1.82)")
    parser.add_argument("--mac", required=True, help="Target device MAC (e.g. aa:bb:cc:dd:ee:ff)")
    parser.add_argument("--gateway", default="192.168.1.254", help="BGW320 gateway IPv4")
    parser.add_argument("--interface", default="", help="Optional Scapy interface name override")
    parser.add_argument("--interval", type=float, default=1.5, help="ARP heartbeat interval (sec)")
    parser.add_argument(
        "--duration",
        type=int,
        default=300,
        help="Auto-restore safety timeout in seconds (default: 300s = 5 min)",
    )
    args = parser.parse_args()

    target_mac = normalize_mac(args.mac)
    target_ip = args.ip.strip()
    if len(target_mac.split(":")) != 6:
        print(f"ERROR: Invalid MAC address: {args.mac!r}", file=sys.stderr)
        return 2
    if target_ip == args.gateway:
        print("ERROR: Refusing to target the gateway IP!", file=sys.stderr)
        return 2

    enforcer = ArpEnforcer(
        gateway_ip=args.gateway,
        interface=args.interface,
        interval=args.interval,
    )

    print("Starting ARP smoke test...")
    enforcer.start()
    try:
        if target_ip == enforcer.host_ip or target_mac in (enforcer.host_mac, enforcer.gateway_mac):
            print("ERROR: Refusing to target host PC or gateway MAC/IP!", file=sys.stderr)
            return 2

        target = BlockedTarget(device_id=0, mac=target_mac, ip=target_ip, name="smoke-test")
        enforcer.sync([target])
        print(
            f"\nPAUSING {target_ip} ({target_mac}) for up to {args.duration}s.\n"
            "Test streaming YouTube / loading a page on that device now.\n"
            "Press Ctrl+C to restore connectivity immediately...\n"
        )
        deadline = time.monotonic() + max(5, args.duration)
        while time.monotonic() < deadline:
            time.sleep(0.5)
        print("\nSafety timeout reached — restoring ARP tables...")
    except KeyboardInterrupt:
        print("\nCtrl+C received — restoring ARP tables...")
    finally:
        enforcer.stop()
        print("Done. Target ARP cache restored.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
