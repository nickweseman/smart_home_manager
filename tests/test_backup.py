from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from app.config import Settings
from app.db import Database, utc_now_iso
from app.enforcers.noop import NoopEnforcer
from app.reconciler import Reconciler


def test_database_backup_to_creates_consistent_snapshot(tmp_path: Path) -> None:
    live_db_path = tmp_path / "live" / "smart_home_manager.db"
    backup_path = tmp_path / "backups" / "smart_home_manager.db"

    db = Database(live_db_path)
    db.init()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO devices (mac, name, last_ip, active, last_seen) VALUES (?, ?, ?, 1, ?)",
            ("aa:bb:cc:dd:ee:01", "Test Tablet", "192.168.1.50", utc_now_iso()),
        )

    written = db.backup_to(backup_path)
    assert written == backup_path
    assert backup_path.is_file()
    # Temp staging file next to the live DB should be cleaned up
    assert list(live_db_path.parent.glob("*.bak.tmp")) == []
    # Backup folder should only contain the clean DB file (no -wal/-shm sidecars)
    assert [p.name for p in backup_path.parent.iterdir()] == ["smart_home_manager.db"]

    conn = sqlite3.connect(str(backup_path))
    try:
        rows = conn.execute("SELECT mac, name, last_ip FROM devices").fetchall()
    finally:
        conn.close()
    assert rows == [("aa:bb:cc:dd:ee:01", "Test Tablet", "192.168.1.50")]


def test_database_backup_to_overwrites_existing_snapshot(tmp_path: Path) -> None:
    live_db_path = tmp_path / "live.db"
    backup_path = tmp_path / "backup.db"

    db = Database(live_db_path)
    db.init()
    db.backup_to(backup_path)

    with db.connect() as conn:
        conn.execute(
            "INSERT INTO devices (mac, name, last_ip, active, last_seen) VALUES (?, ?, ?, 1, ?)",
            ("aa:bb:cc:dd:ee:02", "Updated Device", "192.168.1.51", utc_now_iso()),
        )

    db.backup_to(backup_path)

    conn = sqlite3.connect(str(backup_path))
    try:
        names = [r[0] for r in conn.execute("SELECT name FROM devices").fetchall()]
    finally:
        conn.close()
    assert names == ["Updated Device"]


def test_reconciler_backup_once_noop_when_unconfigured(tmp_path: Path) -> None:
    db = Database(tmp_path / "live.db")
    db.init()
    cfg = Settings(enforcer="noop", db_path=tmp_path / "live.db", backup_path=None)
    reconciler = Reconciler(db, NoopEnforcer(), cfg)

    assert reconciler.backup_once() is None
    assert reconciler.status()["last_backup_at"] == ""


def test_reconciler_backup_loop_skips_when_fresh_and_runs_when_missing(tmp_path: Path) -> None:
    live_db = tmp_path / "live.db"
    backup_path = tmp_path / "backups" / "smart_home_manager.db"

    db = Database(live_db)
    db.init()
    cfg = Settings(
        enforcer="noop",
        db_path=live_db,
        backup_path=backup_path,
        backup_interval=86400,
    )
    reconciler = Reconciler(db, NoopEnforcer(), cfg)

    async def _run_once() -> None:
        task = asyncio.create_task(reconciler._backup_loop())
        try:
            for _ in range(50):
                if reconciler.status()["last_backup_at"]:
                    break
                await asyncio.sleep(0.02)
        finally:
            reconciler._stop.set()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(_run_once())
    assert backup_path.is_file()
    assert reconciler.status()["last_backup_at"] != ""

    # Starting a fresh reconciler when backup is already fresh should NOT immediately overwrite it.
    reconciler2 = Reconciler(db, NoopEnforcer(), cfg)

    async def _run_fresh_check() -> None:
        task = asyncio.create_task(reconciler2._backup_loop())
        try:
            await asyncio.sleep(0.08)
        finally:
            reconciler2._stop.set()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(_run_fresh_check())
    assert reconciler2.status()["last_backup_at"] == ""
