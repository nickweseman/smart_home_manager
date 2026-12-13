from __future__ import annotations

import logging
import re
import socket
import subprocess
import uuid
from dataclasses import dataclass

import httpx
from bs4 import BeautifulSoup

from app.config import Settings, normalize_mac
from app.db import Database, utc_now_iso

logger = logging.getLogger("shm.discovery")

MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{16,}$")

_VENDOR_ALIASES: tuple[tuple[str, str], ...] = (
    ("amazon technologies", "Amazon"),
    ("meta platforms", "Meta"),
    ("nintendo", "Nintendo"),
    ("nvidia", "NVIDIA"),
    ("seiko epson", "Epson"),
    ("google", "Google"),
    ("intel corporate", "Intel"),
    ("dell inc", "Dell"),
    ("apple, inc", "Apple"),
    ("apple inc", "Apple"),
    ("samsung", "Samsung"),
    ("sony", "Sony"),
    ("microsoft", "Microsoft"),
    ("roku", "Roku"),
    ("sonos", "Sonos"),
    ("tp-link", "TP-Link"),
    ("wyze", "Wyze"),
    ("espressif", "Espressif"),
    ("humax", "HUMAX"),
    ("murata", "Murata"),
    ("lg electronics", "LG"),
)

_VENDOR_CACHE: dict[str, str] = {}


def is_randomized_mac(mac: str) -> bool:
    """Return True if the IEEE locally-administered bit (bit 1 of first octet) is set."""
    norm = normalize_mac(mac)
    parts = norm.split(":")
    if len(parts) != 6:
        return False
    try:
        return bool(int(parts[0], 16) & 0x02)
    except ValueError:
        return False


def _shorten_vendor(raw: str) -> str:
    cleaned = re.sub(r"\s+", " ", raw).strip()
    low = cleaned.lower()
    for needle, short in _VENDOR_ALIASES:
        if needle in low:
            return short
    # Strip trailing corporate suffixes for readability
    cleaned = re.sub(
        r",?\s*\b(?:inc\.?|corp\.?|corporation|co\.?,?\s*ltd\.?|ltd\.?|llc|pte\.?\s*ltd\.?|technologies|technology|limited)\b\.?",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).strip(" ,.-")
    return cleaned or raw.strip()


def lookup_mac_vendor(mac: str) -> str:
    """Offline OUI vendor lookup using Scapy's built-in manufacturer database."""
    norm = normalize_mac(mac)
    if not norm or len(norm.split(":")) != 6:
        return ""
    if norm in _VENDOR_CACHE:
        return _VENDOR_CACHE[norm]

    if is_randomized_mac(norm):
        _VENDOR_CACHE[norm] = "Private MAC"
        return "Private MAC"

    vendor = ""
    try:
        from scapy.all import conf

        raw = str(conf.manufdb._get_manuf(norm) or "")
        if raw and normalize_mac(raw) != norm:
            vendor = _shorten_vendor(raw)
    except Exception:
        vendor = ""

    _VENDOR_CACHE[norm] = vendor
    return vendor


def clean_connection_type(raw: str) -> str:
    """Shorten noisy BGW320 connection strings into crisp labels."""
    text = re.sub(r"\s+", " ", raw or "").strip()
    if not text:
        return ""
    low = text.lower()
    if "5 ghz" in low:
        return "Wi-Fi 5 GHz"
    if "2.4 ghz" in low:
        return "Wi-Fi 2.4 GHz"
    if "6 ghz" in low:
        return "Wi-Fi 6 GHz"
    if "1000mbps" in low:
        return "Ethernet (1G)"
    if "100mbps" in low:
        return "Ethernet (100M)"
    if "2500mbps" in low or "5000mbps" in low:
        return "Ethernet"
    if low == "pending":
        return "Pending"
    # Strip trailing "Type: Home Name: <ssid>" if present
    text = re.sub(r"\s+Type:\s*.*$", "", text, flags=re.IGNORECASE).strip()
    return text


def is_generic_device_name(name: str) -> bool:
    """Return True if a hostname/name is unhelpful and should be enriched with vendor info."""
    cleaned = (name or "").strip()
    if not cleaned:
        return True
    low = cleaned.lower()
    if low in ("linux", "lwip0", "unknown", "none", "n/a", "localhost"):
        return True
    if low.startswith("unknown") or low.startswith("android-dhcp-") or low.startswith("device "):
        return True
    if HEX_HASH_RE.match(cleaned):
        return True
    return False


def pick_friendly_name(
    hostname: str,
    vendor: str,
    mac: str,
    ip: str,
    gateway_ip: str,
    is_host: bool,
) -> str:
    if ip and ip == gateway_ip and not is_host:
        return "AT&T Gateway"
    if is_host and is_generic_device_name(hostname):
        return "Host PC"
    if hostname and not is_generic_device_name(hostname):
        return hostname
    suffix = mac[-5:].upper() if len(mac) >= 5 else mac.upper()
    if vendor and vendor != "Private MAC":
        return f"{vendor} ({suffix})"
    if vendor == "Private MAC":
        return f"Private Device ({suffix})"
    return f"Device {suffix}"


@dataclass
class DiscoveredDevice:
    mac: str
    ip: str = ""
    hostname: str = ""
    connection_type: str = ""
    active: bool = True


def get_local_host_mac() -> str:
    node = uuid.getnode()
    return ":".join(f"{(node >> ele) & 0xFF:02x}" for ele in range(40, -1, -8))


def get_local_host_macs(gateway_ip: str = "192.168.1.254") -> frozenset[str]:
    """Return all MAC addresses belonging to this host PC (Ethernet, Wi-Fi, etc.)."""
    macs: set[str] = set()
    primary = normalize_mac(get_local_host_mac())
    if primary:
        macs.add(primary)

    # Best-effort: query Windows `getmac` so every local NIC is auto-protected
    try:
        proc = subprocess.run(
            ["getmac", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for match in MAC_RE.findall(proc.stdout):
            norm = normalize_mac(match)
            if norm and norm != "00:00:00:00:00:00":
                macs.add(norm)
    except OSError:
        pass

    # Best-effort: query Scapy's active route interface MAC
    try:
        from scapy.all import conf, get_if_hwaddr

        iface = str(conf.route.route(gateway_ip)[0] or conf.iface)
        iface_mac = normalize_mac(str(get_if_hwaddr(iface) or ""))
        if iface_mac and iface_mac != "00:00:00:00:00:00":
            macs.add(iface_mac)
    except Exception:
        pass

    return frozenset(macs)


def get_local_host_ip(gateway_ip: str = "192.168.1.254") -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((gateway_ip, 80))
            return s.getsockname()[0]
    except OSError:
        return ""


def _extract_ip_and_hostname(raw_value: str) -> tuple[str, str]:
    """Parse BGW320 'IPv4 Address / Name' values like '192.168.1.82 / kids-ipad'."""
    ip_match = IPV4_RE.search(raw_value)
    ip = ip_match.group(0) if ip_match else ""
    hostname = raw_value
    if "/" in raw_value:
        parts = [p.strip() for p in raw_value.split("/", 1)]
        if ip and ip in parts[0]:
            hostname = parts[1]
        elif ip and ip in parts[1]:
            hostname = parts[0]
    elif ip:
        hostname = raw_value.replace(ip, "").strip(" /()-")
    if hostname.lower() in ("unknown", "none", "-", "n/a", ip.lower()):
        hostname = ""
    return ip, hostname


def _finalize_kv_record(kv: dict[str, str]) -> DiscoveredDevice | None:
    mac_val = ""
    ip_val = ""
    hostname_val = ""
    conn_val = ""
    active_val = True

    for key, val in kv.items():
        k = key.lower().strip()
        v = re.sub(r"\s+", " ", val).strip()
        if "mac" in k:
            m = MAC_RE.search(v)
            if m:
                mac_val = normalize_mac(m.group(0))
        elif "ipv4" in k or "ip address" in k or k == "ip":
            parsed_ip, parsed_name = _extract_ip_and_hostname(v)
            if parsed_ip:
                ip_val = parsed_ip
            if parsed_name and not hostname_val:
                hostname_val = parsed_name
        elif "name" in k or "host" in k:
            if v and v.lower() not in ("unknown", "none", "-", "n/a"):
                hostname_val = v
        elif "connection" in k or "interface" in k:
            conn_val = clean_connection_type(v)
        elif "status" in k:
            low = v.lower()
            if low in ("off", "inactive", "disconnected", "down"):
                active_val = False
            elif low in ("on", "active", "connected", "up"):
                active_val = True

    if not mac_val:
        return None
    return DiscoveredDevice(
        mac=mac_val,
        ip=ip_val,
        hostname=hostname_val,
        connection_type=conn_val,
        active=active_val,
    )


def parse_bgw320_devices_html(html: str) -> list[DiscoveredDevice]:
    """Parse the unauthenticated AT&T BGW320-500 /cgi-bin/devices.ha page.

    Supports both vertical key-value block tables (standard BGW320 firmware) and
    horizontal multi-column device tables.
    """
    soup = BeautifulSoup(html, "html.parser")
    devices: dict[str, DiscoveredDevice] = {}

    for table in soup.find_all("table"):
        text = table.get_text(" ", strip=True)
        if not MAC_RE.search(text):
            continue

        rows = table.find_all("tr")
        if not rows:
            continue

        # Detect horizontal table header row (e.g., MAC | IP | Name | Status)
        first_cells = [c.get_text(" ", strip=True).lower() for c in rows[0].find_all(["th", "td"])]
        has_horizontal_header = (
            len(first_cells) >= 3
            and any("mac" in c for c in first_cells)
            and any("ip" in c or "name" in c for c in first_cells)
        )

        if has_horizontal_header:
            for tr in rows[1:]:
                cells = [c.get_text(" ", strip=True) for c in tr.find_all(["td", "th"])]
                if len(cells) < 2:
                    continue
                kv = {
                    first_cells[i]: cells[i]
                    for i in range(min(len(first_cells), len(cells)))
                }
                rec = _finalize_kv_record(kv)
                if rec:
                    devices[rec.mac] = rec
            continue

        # Vertical key-value blocks (BGW320 renders 1 device per table or separated by blank/divider rows)
        current: dict[str, str] = {}
        for tr in rows:
            cells = [c.get_text(" ", strip=True) for c in tr.find_all(["th", "td"])]
            if len(cells) < 2:
                if current:
                    rec = _finalize_kv_record(current)
                    if rec:
                        devices[rec.mac] = rec
                    current = {}
                continue

            key = cells[0].strip().rstrip(":")
            val = " ".join(c for c in cells[1:] if c).strip()
            key_low = key.lower()

            # A repeated MAC Address row starts a new device block within the same table
            if "mac" in key_low and any("mac" in k.lower() for k in current):
                rec = _finalize_kv_record(current)
                if rec:
                    devices[rec.mac] = rec
                current = {}

            if key:
                current[key] = val

        if current:
            rec = _finalize_kv_record(current)
            if rec:
                devices[rec.mac] = rec

    return list(devices.values())


def fetch_bgw320_devices(gateway_ip: str = "192.168.1.254", timeout: float = 10.0) -> list[DiscoveredDevice]:
    """Read-only HTTP GET to the BGW320-500 unauthenticated devices.ha status page."""
    url = f"http://{gateway_ip}/cgi-bin/devices.ha"
    response = httpx.get(url, timeout=timeout, follow_redirects=True)
    response.raise_for_status()
    return parse_bgw320_devices_html(response.text)


def parse_os_arp_table(output: str) -> list[DiscoveredDevice]:
    """Parse Windows/Linux `arp -a` output as a fallback discovery source."""
    devices: dict[str, DiscoveredDevice] = {}
    for line in output.splitlines():
        ip_m = IPV4_RE.search(line)
        mac_m = MAC_RE.search(line)
        if not ip_m or not mac_m:
            continue
        ip = ip_m.group(0)
        mac = normalize_mac(mac_m.group(0))
        # Skip broadcast / multicast entries
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e") or mac.startswith("33:33"):
            continue
        if ip.endswith(".255") or ip.startswith("224.") or ip.startswith("239."):
            continue
        devices[mac] = DiscoveredDevice(mac=mac, ip=ip, active=True)
    return list(devices.values())


def read_local_arp_devices() -> list[DiscoveredDevice]:
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5, check=False)
        return parse_os_arp_table(proc.stdout)
    except OSError as exc:
        logger.warning("Local arp -a fallback failed: %s", exc)
        return []


def discover_lan_devices(gateway_ip: str = "192.168.1.254") -> tuple[list[DiscoveredDevice], str]:
    """Discover LAN devices from BGW320 devices.ha (read-only), falling back to OS ARP cache."""
    by_mac: dict[str, DiscoveredDevice] = {}
    source = "bgw320"

    try:
        bgw_devices = fetch_bgw320_devices(gateway_ip)
        for d in bgw_devices:
            by_mac[d.mac] = d
    except Exception as exc:
        logger.warning("BGW320 discovery (%s/cgi-bin/devices.ha) unavailable: %s", gateway_ip, exc)
        source = "arp-cache"

    # Merge OS ARP table entries (fills in missing IPs or acts as full fallback)
    for arp_dev in read_local_arp_devices():
        if arp_dev.mac not in by_mac:
            by_mac[arp_dev.mac] = arp_dev
        elif not by_mac[arp_dev.mac].ip and arp_dev.ip:
            by_mac[arp_dev.mac].ip = arp_dev.ip

    return list(by_mac.values()), source


def sync_discovered_devices(db: Database, cfg: Settings) -> tuple[int, str]:
    """Upsert discovered LAN devices into SQLite and enforce gateway/host auto-protection."""
    discovered, source = discover_lan_devices(cfg.gateway_ip)
    host_macs = get_local_host_macs(cfg.gateway_ip)
    host_ip = get_local_host_ip(cfg.gateway_ip)
    now_iso = utc_now_iso()

    discovered_macs = {d.mac for d in discovered}

    with db.connect() as conn:
        for dev in discovered:
            mac = normalize_mac(dev.mac)
            if not mac:
                continue

            is_host = mac in host_macs or (bool(host_ip) and dev.ip == host_ip)
            effective_ip = dev.ip
            if is_host and effective_ip == cfg.gateway_ip:
                effective_ip = host_ip

            is_auto_protected = (
                effective_ip == cfg.gateway_ip
                or is_host
                or mac in cfg.protected_macs
            )

            vendor = lookup_mac_vendor(mac)
            conn_label = clean_connection_type(dev.connection_type)
            suggested_name = pick_friendly_name(
                hostname=dev.hostname,
                vendor=vendor,
                mac=mac,
                ip=effective_ip,
                gateway_ip=cfg.gateway_ip,
                is_host=is_host,
            )

            existing = conn.execute(
                "SELECT id, name, hostname, protected FROM devices WHERE mac = ?", (mac,)
            ).fetchone()

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices (mac, name, hostname, vendor, last_ip, connection_type, active, last_seen, protected)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mac,
                        suggested_name,
                        dev.hostname,
                        vendor,
                        effective_ip,
                        conn_label,
                        1 if dev.active else 0,
                        now_iso,
                        1 if is_auto_protected else 0,
                    ),
                )
            else:
                # Only upgrade name automatically if the current name is still generic/untouched
                existing_name = str(existing["name"] or "")
                new_name = (
                    suggested_name
                    if is_generic_device_name(existing_name) and not is_generic_device_name(suggested_name)
                    else existing_name
                )
                new_protected = 1 if (existing["protected"] or is_auto_protected) else 0
                conn.execute(
                    """
                    UPDATE devices
                    SET name = ?,
                        hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
                        vendor = CASE WHEN ? != '' THEN ? ELSE vendor END,
                        last_ip = CASE WHEN ? != '' THEN ? ELSE last_ip END,
                        connection_type = CASE WHEN ? != '' THEN ? ELSE connection_type END,
                        active = ?,
                        last_seen = CASE WHEN ? = 1 THEN ? ELSE last_seen END,
                        protected = ?
                    WHERE id = ?
                    """,
                    (
                        new_name,
                        dev.hostname,
                        dev.hostname,
                        vendor,
                        vendor,
                        effective_ip,
                        effective_ip,
                        conn_label,
                        conn_label,
                        1 if dev.active else 0,
                        1 if dev.active else 0,
                        now_iso,
                        new_protected,
                        int(existing["id"]),
                    ),
                )

            # DHCP reuse: an active device now holds this IP, so any other record still
            # pointing at it is stale. Clearing it keeps the enforcer from ever
            # blackholing the new owner on behalf of an old (blocked) device.
            if dev.active and effective_ip:
                conn.execute(
                    "UPDATE devices SET last_ip = '' WHERE last_ip = ? AND mac != ?",
                    (effective_ip, mac),
                )

        # Mark previously seen devices that did not appear in this scan as inactive
        if discovered_macs:
            placeholders = ",".join("?" for _ in discovered_macs)
            conn.execute(
                f"UPDATE devices SET active = 0 WHERE mac NOT IN ({placeholders})",
                tuple(discovered_macs),
            )

    return len(discovered), source
