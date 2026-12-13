from __future__ import annotations

import logging
import threading

from app.enforcers.base import BaseEnforcer, BlockedTarget

logger = logging.getLogger("shm.enforcer.noop")


class NoopEnforcer(BaseEnforcer):
    """Safe dry-run enforcer. Tracks desired blocks without sending network packets."""

    name = "noop"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._targets: dict[str, BlockedTarget] = {}

    def start(self) -> None:
        logger.info("NoopEnforcer started (dry-run mode — no packets will be sent).")

    def stop(self) -> None:
        self.release_all()
        logger.info("NoopEnforcer stopped.")

    def sync(self, targets: list[BlockedTarget]) -> None:
        with self._lock:
            new_map = {t.mac: t for t in targets}
            added = set(new_map) - set(self._targets)
            removed = set(self._targets) - set(new_map)
            for mac in sorted(added):
                t = new_map[mac]
                logger.info("[DRY-RUN] Would BLOCK %s (%s / %s)", t.name, t.mac, t.ip)
            for mac in sorted(removed):
                t = self._targets[mac]
                logger.info("[DRY-RUN] Would UNBLOCK %s (%s / %s)", t.name, t.mac, t.ip)
            self._targets = new_map

    def release_all(self) -> None:
        with self._lock:
            if self._targets:
                logger.info("[DRY-RUN] Released all %d blocked device(s).", len(self._targets))
            self._targets.clear()

    def target_status(self) -> dict[int, dict]:
        with self._lock:
            return {t.device_id: {"state": "dry_run", "ip": t.ip} for t in self._targets.values()}

    def status(self) -> dict:
        with self._lock:
            return {
                "enforcer": self.name,
                "mode": "dry-run",
                "active_targets": len(self._targets),
            }
