#!/usr/bin/env python3
"""Standalone Phase 0 check: read-only discovery against AT&T BGW320-500 devices.ha."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.discovery import discover_lan_devices, get_local_host_ip, get_local_host_mac


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only device discovery from AT&T BGW320-500 (/cgi-bin/devices.ha)."
    )
    parser.add_argument("--gateway", default="192.168.1.254", help="Gateway IPv4 (default: 192.168.1.254)")
    args = parser.parse_args()

    host_ip = get_local_host_ip(args.gateway)
    host_mac = get_local_host_mac()
    print(f"Host PC : {host_ip or '?'} ({host_mac})")
    print(f"Gateway : {args.gateway}")
    print()

    devices, source = discover_lan_devices(args.gateway)
    print(f"Discovered {len(devices)} device(s) via {source}:\n")
    if not devices:
        print("  (none found)")
        return 1

    print(f"{'MAC':<19} {'IP':<16} {'ACTIVE':<7} {'CONN':<16} {'HOSTNAME'}")
    print("-" * 80)
    for d in sorted(devices, key=lambda x: (not x.active, x.ip or "999", x.mac)):
        flag = "yes" if d.active else "no"
        print(f"{d.mac:<19} {d.ip:<16} {flag:<7} {d.connection_type[:15]:<16} {d.hostname}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
