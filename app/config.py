from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(env_path: Path) -> None:
    """Minimal .env loader (no extra dependency; never overrides existing env vars)."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
_load_dotenv(PROJECT_ROOT / ".env")


def normalize_mac(mac: str | None) -> str:
    """Normalize a MAC address to lowercase colon-separated aa:bb:cc:dd:ee:ff."""
    if not mac:
        return ""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = [p for p in cleaned.split(":") if p]
    if len(parts) == 6 and all(len(p) == 2 for p in parts):
        return ":".join(parts)
    return cleaned


_HEX_OCTET = frozenset("0123456789abcdef")


def is_valid_unicast_mac(mac: str | None) -> bool:
    """True only for a well-formed, non-null, unicast MAC (safe to target with ARP frames).

    Rejects broadcast/multicast (I/G bit set, e.g. ff:ff:..., 01:00:5e:..., 33:33:...) because
    sending spoofed ARP replies to those would poison every host on the LAN.
    """
    norm = normalize_mac(mac)
    parts = norm.split(":")
    if len(parts) != 6 or not all(len(p) == 2 and set(p) <= _HEX_OCTET for p in parts):
        return False
    if norm == "00:00:00:00:00:00":
        return False
    return not (int(parts[0], 16) & 0x01)


def _parse_mac_set(raw: str) -> frozenset[str]:
    macs: set[str] = set()
    for part in raw.split(","):
        cleaned = normalize_mac(part)
        if cleaned:
            macs.add(cleaned)
    return frozenset(macs)


def _resolve_db_path(raw: str) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        return PROJECT_ROOT / path
    return path


def _resolve_optional_path(raw: str) -> Path | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    return _resolve_db_path(cleaned)


@dataclass(frozen=True)
class Settings:
    enforcer: str = field(
        default_factory=lambda: os.getenv("SHM_ENFORCER", "noop").strip().lower()
    )
    gateway_ip: str = field(
        default_factory=lambda: os.getenv("SHM_GATEWAY_IP", "192.168.1.254").strip()
    )
    interface: str = field(
        default_factory=lambda: os.getenv("SHM_INTERFACE", "").strip()
    )
    timezone: str = field(
        default_factory=lambda: os.getenv("SHM_TZ", "America/Chicago").strip()
    )
    db_path: Path = field(
        default_factory=lambda: _resolve_db_path(
            os.getenv("SHM_DB_PATH", "smart_home_manager.db").strip()
        )
    )
    reconcile_interval: float = field(
        default_factory=lambda: float(os.getenv("SHM_RECONCILE_INTERVAL", "15"))
    )
    discovery_interval: float = field(
        default_factory=lambda: float(os.getenv("SHM_DISCOVERY_INTERVAL", "60"))
    )
    arp_interval: float = field(
        default_factory=lambda: float(os.getenv("SHM_ARP_INTERVAL", "0.5"))
    )
    protected_macs: frozenset[str] = field(
        default_factory=lambda: _parse_mac_set(os.getenv("SHM_PROTECTED_MACS", ""))
    )
    api_token: str = field(
        default_factory=lambda: os.getenv("SHM_API_TOKEN", "").strip()
    )
    data_dir: Path = field(
        default_factory=lambda: _resolve_db_path(
            os.getenv("SHM_DATA_DIR", "data").strip() or "data"
        )
    )
    public_url: str = field(
        default_factory=lambda: os.getenv("SHM_PUBLIC_URL", "").strip()
    )
    backup_path: Path | None = field(
        default_factory=lambda: _resolve_optional_path(
            os.getenv("SHM_BACKUP_PATH", "")
        )
    )
    backup_interval: float = field(
        default_factory=lambda: float(os.getenv("SHM_BACKUP_INTERVAL", "86400"))
    )
