from __future__ import annotations

from app.config import Settings
from app.enforcers.arp import ArpEnforcer
from app.enforcers.base import BaseEnforcer, BlockedTarget
from app.enforcers.noop import NoopEnforcer


def build_enforcer(cfg: Settings) -> BaseEnforcer:
    if cfg.enforcer == "arp":
        return ArpEnforcer(
            gateway_ip=cfg.gateway_ip,
            interface=cfg.interface,
            interval=cfg.arp_interval,
        )
    if cfg.enforcer == "noop":
        return NoopEnforcer()
    raise ValueError(
        f"Unsupported SHM_ENFORCER value: {cfg.enforcer!r} (expected 'noop' or 'arp')"
    )


__all__ = ["BaseEnforcer", "BlockedTarget", "ArpEnforcer", "NoopEnforcer", "build_enforcer"]
