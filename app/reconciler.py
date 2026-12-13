from __future__ import annotations

import asyncio
import logging
import threading
from datetime import datetime, timezone

from app.config import Settings, normalize_mac
from app.db import Database, utc_now_iso
from app.discovery import get_local_host_ip, get_local_host_macs, sync_discovered_devices
from app.enforcers.base import BaseEnforcer, BlockedTarget
from app.resolver import ResolvedState, load_snapshot_from_db, resolve_all_devices

logger = logging.getLogger("shm.reconciler")


class Reconciler:
    """Periodic + on-demand reconciler syncing desired DB state to the active BaseEnforcer."""

    def __init__(self, db: Database, enforcer: BaseEnforcer, cfg: Settings) -> None:
        self.db = db
        self.enforcer = enforcer
        self.cfg = cfg
        self._trigger = asyncio.Event()
        self._stop = asyncio.Event()
        self._discover_lock = threading.Lock()
        self._tasks: list[asyncio.Task] = []
        self._last_reconcile_at: str = ""
        self._last_discovery_at: str = ""
        self._last_discovery_source: str = ""
        self._host_macs = get_local_host_macs(cfg.gateway_ip)
        self._host_ip = get_local_host_ip(cfg.gateway_ip)

    def start(self) -> None:
        self._stop.clear()
        self._tasks = [
            asyncio.create_task(self._reconcile_loop(), name="shm-reconcile"),
            asyncio.create_task(self._discovery_loop(), name="shm-discovery"),
        ]

    async def stop(self) -> None:
        self._stop.set()
        self._trigger.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def trigger_now(self) -> None:
        """Wake the reconciler immediately after any API mutation."""
        self._trigger.set()

    def _is_hard_protected(self, mac: str, ip: str, protected_flag: bool) -> bool:
        norm = normalize_mac(mac)
        if protected_flag:
            return True
        if ip and ip in (self.cfg.gateway_ip, self._host_ip):
            return True
        if norm and (norm in self._host_macs or norm in self.cfg.protected_macs):
            return True
        return False

    @staticmethod
    def _owns_ip(
        device_id: int,
        ip: str,
        ip_claimants: dict[str, list[int]],
        active_ids: set[int],
    ) -> bool:
        """True if `device_id` is the unambiguous current holder of `ip`.

        ARP blocking targets an IP at the gateway, so poisoning a stale record whose IP has
        since been leased to another device would cut off the wrong device. When several
        records share an IP, only the sole *active* claimant is trusted.
        """
        claimants = ip_claimants.get(ip, [])
        if len(claimants) <= 1:
            return True
        active_claimants = [c for c in claimants if c in active_ids]
        return active_claimants == [device_id]

    def reconcile_once(self) -> dict[int, ResolvedState]:
        """Compute effective state for all devices, update enforcement_state, and sync Enforcer."""
        now_utc = datetime.now(timezone.utc)
        now_iso = utc_now_iso()

        with self.db.connect() as conn:
            devices, groups, rules, schedules = load_snapshot_from_db(conn)
            resolved = resolve_all_devices(devices, groups, rules, schedules, now_utc)

            existing_states = {
                int(r["device_id"]): r
                for r in conn.execute("SELECT * FROM enforcement_state").fetchall()
            }
            active_ids = {
                int(r["id"]) for r in conn.execute("SELECT id FROM devices WHERE active = 1")
            }
            ip_claimants: dict[str, list[int]] = {}
            for dev in devices:
                if dev.last_ip:
                    ip_claimants.setdefault(dev.last_ip, []).append(dev.id)

            targets: list[BlockedTarget] = []
            for dev in devices:
                state = resolved[dev.id]
                # Defense-in-depth self-lockout guard
                effective_blocked = state.blocked and not self._is_hard_protected(
                    dev.mac, dev.last_ip, dev.protected
                )
                effective_reason = state.reason if effective_blocked else (
                    "Protected device" if self._is_hard_protected(dev.mac, dev.last_ip, dev.protected)
                    else state.reason
                )

                prev = existing_states.get(dev.id)
                since = (
                    str(prev["since"])
                    if prev is not None and bool(prev["blocked"]) == effective_blocked
                    else now_iso
                )

                conn.execute(
                    """
                    INSERT INTO enforcement_state (device_id, blocked, reason, ip_applied, since, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id) DO UPDATE SET
                        blocked = excluded.blocked,
                        reason = excluded.reason,
                        ip_applied = excluded.ip_applied,
                        since = excluded.since,
                        updated_at = excluded.updated_at
                    """,
                    (
                        dev.id,
                        1 if effective_blocked else 0,
                        effective_reason,
                        dev.last_ip if effective_blocked else "",
                        since,
                        now_iso,
                    ),
                )

                if effective_blocked and dev.last_ip:
                    if not self._owns_ip(dev.id, dev.last_ip, ip_claimants, active_ids):
                        logger.warning(
                            "Not enforcing block on %s (%s): IP %s is also claimed by another "
                            "device (stale DHCP lease?)",
                            dev.name,
                            dev.mac,
                            dev.last_ip,
                        )
                        continue
                    targets.append(
                        BlockedTarget(
                            device_id=dev.id,
                            mac=dev.mac,
                            ip=dev.last_ip,
                            name=dev.name,
                        )
                    )

        self.enforcer.sync(targets)
        self._last_reconcile_at = now_iso
        return resolved

    def discover_once(self) -> tuple[int, str]:
        with self._discover_lock:
            count, source = sync_discovered_devices(self.db, self.cfg)
            self._last_discovery_at = utc_now_iso()
            self._last_discovery_source = source
            return count, source

    async def _reconcile_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.to_thread(self.reconcile_once)
            except Exception as exc:
                logger.exception("Reconcile pass failed: %s", exc)

            self._trigger.clear()
            try:
                await asyncio.wait_for(
                    self._trigger.wait(), timeout=max(2.0, self.cfg.reconcile_interval)
                )
            except asyncio.TimeoutError:
                pass

    async def _discovery_loop(self) -> None:
        while not self._stop.is_set():
            try:
                count, source = await asyncio.to_thread(self.discover_once)
                logger.debug("Discovery (%s) synced %d device(s).", source, count)
                self.trigger_now()
            except Exception as exc:
                logger.exception("Discovery pass failed: %s", exc)

            try:
                await asyncio.wait_for(
                    self._stop.wait(), timeout=max(10.0, self.cfg.discovery_interval)
                )
            except asyncio.TimeoutError:
                pass

    def status(self) -> dict:
        return {
            **self.enforcer.status(),
            "last_reconcile_at": self._last_reconcile_at,
            "last_discovery_at": self._last_discovery_at,
            "last_discovery_source": self._last_discovery_source,
        }
