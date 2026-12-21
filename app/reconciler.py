from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from app.config import Settings, normalize_mac
from app.db import Database, log_audit, utc_now_iso
from app.discovery import (
    get_gateway_blackholed_ips,
    get_local_host_ip,
    get_local_host_macs,
    sync_discovered_devices,
)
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
        self._last_backup_at: str = ""
        self._host_macs = get_local_host_macs(cfg.gateway_ip)
        self._host_ip = get_local_host_ip(cfg.gateway_ip)
        # device_id -> why a paused device is / is not handed to the enforcer (last pass)
        self._block_plan: dict[int, dict] = {}
        self._plan_lock = threading.Lock()
        self.enforcer.on_ip_change = self._handle_enforcer_ip_change

    def start(self) -> None:
        self._stop.clear()
        self._tasks = [
            asyncio.create_task(self._reconcile_loop(), name="shm-reconcile"),
            asyncio.create_task(self._discovery_loop(), name="shm-discovery"),
        ]
        if self.cfg.backup_path is not None:
            self._tasks.append(
                asyncio.create_task(self._backup_loop(), name="shm-backup")
            )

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
            block_plan: dict[int, dict] = {}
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

                if effective_blocked and not dev.last_ip:
                    block_plan[dev.id] = {"code": "no_ip", "ip": ""}
                if effective_blocked and dev.last_ip:
                    if not self._owns_ip(dev.id, dev.last_ip, ip_claimants, active_ids):
                        block_plan[dev.id] = {"code": "ip_conflict", "ip": dev.last_ip}
                        logger.warning(
                            "Not enforcing block on %s (%s): IP %s is also claimed by another "
                            "device (stale DHCP lease?)",
                            dev.name,
                            dev.mac,
                            dev.last_ip,
                        )
                        continue
                    block_plan[dev.id] = {"code": "sent", "ip": dev.last_ip}
                    targets.append(
                        BlockedTarget(
                            device_id=dev.id,
                            mac=dev.mac,
                            ip=dev.last_ip,
                            name=dev.name,
                            recently_active=dev.id in active_ids,
                        )
                    )

        self.enforcer.sync(targets)
        with self._plan_lock:
            self._block_plan = block_plan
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

    def backup_once(self) -> Path | None:
        if self.cfg.backup_path is None:
            return None
        dest = self.db.backup_to(self.cfg.backup_path)
        self._last_backup_at = utc_now_iso()
        logger.info("SQLite backup written to %s", dest)
        return dest

    async def _backup_loop(self) -> None:
        assert self.cfg.backup_path is not None
        interval = max(60.0, self.cfg.backup_interval)
        # Skip an immediate backup on restart if a fresh snapshot already exists.
        initial_delay = 0.0
        try:
            if self.cfg.backup_path.is_file():
                age = max(0.0, time.time() - self.cfg.backup_path.stat().st_mtime)
                if age < interval:
                    initial_delay = interval - age
        except OSError:
            initial_delay = 0.0

        if initial_delay > 0.0:
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=initial_delay)
                return
            except asyncio.TimeoutError:
                pass

        while not self._stop.is_set():
            try:
                await asyncio.to_thread(self.backup_once)
            except Exception as exc:
                logger.exception("SQLite backup failed: %s", exc)

            try:
                await asyncio.wait_for(self._stop.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass

    def _handle_enforcer_ip_change(self, device_id: int, mac: str, old_ip: str, new_ip: str) -> None:
        """A blocked device was seen sending ARP from a new IP: record it like discovery would."""
        with self.db.connect() as conn:
            cur = conn.execute(
                "UPDATE devices SET last_ip = ?, active = 1, last_seen = ? WHERE id = ? AND mac = ?",
                (new_ip, utc_now_iso(), device_id, normalize_mac(mac)),
            )
            if cur.rowcount:
                # Same stale-IP rule as discovery: the active holder owns the IP.
                conn.execute(
                    "UPDATE devices SET last_ip = '' WHERE last_ip = ? AND id != ?",
                    (new_ip, device_id),
                )
                log_audit(conn, "enforcer", "ip_change", f"#{device_id} {old_ip} -> {new_ip}")

    def enforcement_status(self) -> dict[int, dict]:
        """Per paused device: is the block really in effect, and if not, why.

        code: confirmed | blocking | waiting | no_ip | ip_conflict | dry_run | pending
        """
        with self._plan_lock:
            plan = dict(self._block_plan)
        live = self.enforcer.target_status()
        router_ips = get_gateway_blackholed_ips()
        out: dict[int, dict] = {}
        for device_id, entry in plan.items():
            code = entry["code"]
            ip = entry["ip"]
            if code == "sent":
                t = live.get(device_id)
                if t is None:
                    code = "pending"
                else:
                    ip = t.get("ip") or ip
                    state = t.get("state")
                    if state == "dry_run":
                        code = "dry_run"
                    elif state == "blocking":
                        code = "confirmed" if ip in router_ips else "blocking"
                    else:
                        code = "waiting"
            out[device_id] = {"code": code, "ip": ip}
        return out

    def status(self) -> dict:
        return {
            **self.enforcer.status(),
            "last_reconcile_at": self._last_reconcile_at,
            "last_discovery_at": self._last_discovery_at,
            "last_discovery_source": self._last_discovery_source,
            "last_backup_at": self._last_backup_at,
        }
