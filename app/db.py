from __future__ import annotations

import os
import shutil
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SYSTEM_GROUP_EVERYONE = "Everyone"

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    last_ip TEXT NOT NULL DEFAULT '',
    connection_type TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 0,
    last_seen TEXT NOT NULL,
    protected INTEGER NOT NULL DEFAULT 0,
    favorite INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    is_system INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS device_groups (
    device_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    PRIMARY KEY (device_id, group_id),
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
    FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('device', 'group')),
    target_id INTEGER NOT NULL,
    days_mask INTEGER NOT NULL DEFAULT 127,
    start_local TEXT NOT NULL,
    end_local TEXT NOT NULL,
    tz TEXT NOT NULL DEFAULT 'America/Chicago',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL CHECK (target_type IN ('device', 'group')),
    target_id INTEGER NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('block', 'allow')),
    source TEXT NOT NULL CHECK (source IN ('manual', 'schedule')),
    schedule_id INTEGER NULL,
    starts_at TEXT NOT NULL,
    ends_at TEXT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (schedule_id) REFERENCES schedules(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS enforcement_state (
    device_id INTEGER PRIMARY KEY,
    blocked INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    ip_applied TEXT NOT NULL DEFAULT '',
    since TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'ui',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_rules_target ON rules(target_type, target_id, ends_at);
CREATE INDEX IF NOT EXISTS idx_schedules_target ON schedules(target_type, target_id, enabled);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
"""


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso() -> str:
    return format_utc_iso(datetime.now(timezone.utc))


def parse_utc_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def log_audit(conn: sqlite3.Connection, actor: str, action: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
        (utc_now_iso(), actor, action, detail),
    )


class Database:
    """Thin SQLite wrapper handling schema setup, WAL mode, and connections."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def init(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(SCHEMA_SQL)
            # Idempotent migrations for existing databases
            dev_cols = {
                str(r["name"]) for r in conn.execute("PRAGMA table_info(devices)").fetchall()
            }
            if "favorite" not in dev_cols:
                conn.execute(
                    "ALTER TABLE devices ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0"
                )
            if "vendor" not in dev_cols:
                conn.execute(
                    "ALTER TABLE devices ADD COLUMN vendor TEXT NOT NULL DEFAULT ''"
                )
            conn.execute(
                "INSERT OR IGNORE INTO groups (name, is_system) VALUES (?, 1)",
                (SYSTEM_GROUP_EVERYONE,),
            )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def backup_to(self, dest: Path | str) -> Path:
        """Write a consistent SQLite online backup to ``dest``.

        Stages the snapshot next to the live DB (outside cloud-synced folders) and
        atomically moves it into place so sync clients only ever see one clean file.
        """
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(f".{self.path.name}.{os.getpid()}.bak.tmp")
        try:
            src = sqlite3.connect(str(self.path), timeout=30.0)
            try:
                dst = sqlite3.connect(str(tmp_path), timeout=30.0)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()

            last_err: OSError | None = None
            for attempt in range(3):
                try:
                    os.replace(tmp_path, dest_path)
                    last_err = None
                    break
                except PermissionError as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(0.5)
                except OSError:
                    # Cross-volume move fallback
                    shutil.copy2(tmp_path, dest_path)
                    tmp_path.unlink(missing_ok=True)
                    last_err = None
                    break
            if last_err is not None:
                raise last_err
            return dest_path
        finally:
            tmp_path.unlink(missing_ok=True)
