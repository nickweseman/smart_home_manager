from __future__ import annotations

import ipaddress
import logging
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import Settings, is_valid_unicast_mac, normalize_mac
from app.db import Database, format_utc_iso, log_audit, utc_now_iso
from app.enforcers import BaseEnforcer, build_enforcer
from app.mcp import build_mcp_router
from app.mcp_auth import ParsedScryptHash, load_static_token_hash
from app.mcp_oauth import (
    OAuthServer,
    load_or_create_signing_key,
    load_public_url,
    load_static_client,
)
from app.reconciler import Reconciler
from app.resolver import (
    is_rule_active,
    load_snapshot_from_db,
    pick_pending_rule,
    resolve_all_devices,
    resolve_groups,
    resolve_manual_rule_window,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("shm.api")

STATIC_DIR = Path(__file__).resolve().parent / "static"
HHMM_RE = re.compile(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$", re.ASCII)


class DeviceCreate(BaseModel):
    mac: str = Field(min_length=11, max_length=32)
    name: str = Field(default="", max_length=80)
    last_ip: str = Field(default="", max_length=45)
    protected: bool = False
    favorite: bool = False


class DeviceUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=80)
    protected: bool | None = None
    favorite: bool | None = None
    group_ids: list[int] | None = None


class FavoritesUpdate(BaseModel):
    device_ids: list[int] = Field(default_factory=list)


class GroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    device_ids: list[int] = Field(default_factory=list)


class GroupUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=60)
    device_ids: list[int] | None = None


class RuleRequest(BaseModel):
    action: Literal["block", "allow"]
    duration_minutes: int | None = Field(default=None, ge=1, le=60 * 24 * 30)
    starts_at: str | None = Field(default=None, max_length=64)
    ends_at: str | None = Field(default=None, max_length=64)


class ScheduleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    target_type: Literal["device", "group"]
    target_id: int
    days_mask: int = Field(default=127, ge=1, le=127)
    start_local: str
    end_local: str
    tz: str | None = None
    enabled: bool = True


class ScheduleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    days_mask: int | None = Field(default=None, ge=1, le=127)
    start_local: str | None = None
    end_local: str | None = None
    tz: str | None = None
    enabled: bool | None = None


class PanicRequest(BaseModel):
    disable_schedules: bool = False


def _validate_hhmm(value: str) -> str:
    cleaned = value.strip()
    if not HHMM_RE.match(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid time {value!r}; expected 24-hour HH:MM (e.g. '21:00').",
        )
    return cleaned


def _validate_tz(value: str) -> str:
    cleaned = value.strip()
    try:
        if not cleaned:
            raise ValueError("empty timezone")
        ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown IANA timezone: {value!r}",
        ) from exc
    return cleaned


def _require_name(value: str, what: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail=f"{what} name cannot be blank")
    return cleaned


def _validate_lan_ip(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"Invalid IPv4 address {value!r}"
        ) from exc


def _existing_device_ids(conn, device_ids) -> list[int]:
    wanted = sorted(set(device_ids))
    if not wanted:
        return []
    placeholders = ",".join("?" for _ in wanted)
    rows = conn.execute(
        f"SELECT id FROM devices WHERE id IN ({placeholders})", tuple(wanted)
    ).fetchall()
    return sorted(int(r["id"]) for r in rows)


def create_app(
    cfg: Settings | None = None,
    enforcer: BaseEnforcer | None = None,
    start_background: bool = True,
    mcp_static_token_hash: ParsedScryptHash | None = None,
    oauth_server: OAuthServer | None = None,
) -> FastAPI:
    settings = cfg or Settings()
    db = Database(settings.db_path)
    db.init()
    active_enforcer = enforcer or build_enforcer(settings)
    reconciler = Reconciler(db=db, enforcer=active_enforcer, cfg=settings)

    static_mcp_hash = (
        mcp_static_token_hash
        if mcp_static_token_hash is not None
        else load_static_token_hash(settings.data_dir)
    )
    active_oauth = oauth_server
    if active_oauth is None:
        resolved_public_url = load_public_url(settings.data_dir, env_override=settings.public_url)
        if resolved_public_url:
            signing_key = load_or_create_signing_key(settings.data_dir)
            static_client = load_static_client(settings.data_dir)
            active_oauth = OAuthServer(
                public_url=resolved_public_url,
                signing_key=signing_key,
                store_path=settings.data_dir / "oauth_store.json",
                static_client=static_client,
            )

    def require_auth(
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
    ) -> None:
        if not settings.api_token:
            return
        bearer = ""
        if authorization and authorization.lower().startswith("bearer "):
            bearer = authorization[7:].strip()
        expected = settings.api_token.encode()
        if bearer and secrets.compare_digest(bearer.encode(), expected):
            return
        if token and secrets.compare_digest(token.encode(), expected):
            return
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API token")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        active_enforcer.start()
        if start_background:
            reconciler.start()
        try:
            yield
        finally:
            if start_background:
                await reconciler.stop()
            active_enforcer.stop()

    app = FastAPI(title="Smart Home Manager", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.db = db
    app.state.enforcer = active_enforcer
    app.state.reconciler = reconciler
    app.state.oauth_server = active_oauth

    @app.middleware("http")
    async def no_cache_api_middleware(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        elif request.url.path in ("/", "/index.html") or request.url.path.startswith(("/js/", "/css/")):
            response.headers["Cache-Control"] = "no-cache"
        return response

    def _insert_manual_rule(
        conn,
        target_type: str,
        target_id: int,
        action: str,
        duration_minutes: int | None,
        actor: str,
        label: str,
        starts_at: str | None = None,
        ends_at: str | None = None,
    ) -> tuple[int, str, str | None, bool]:
        now = datetime.now(timezone.utc)
        now_iso = format_utc_iso(now)
        try:
            start_dt, end_dt, is_future = resolve_manual_rule_window(
                starts_at=starts_at,
                ends_at=ends_at,
                duration_minutes=duration_minutes,
                tz_name=settings.timezone,
                now_utc=now,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        starts_iso = format_utc_iso(start_dt)
        ends_iso = format_utc_iso(end_dt) if end_dt is not None else None

        if is_future:
            # Replace only existing future pending manual rules so an active rule isn't disturbed
            conn.execute(
                "DELETE FROM rules WHERE target_type = ? AND target_id = ? AND source = 'manual' AND starts_at > ?",
                (target_type, target_id, now_iso),
            )
        else:
            # Immediate rule replaces prior manual rules for this target
            conn.execute(
                "DELETE FROM rules WHERE target_type = ? AND target_id = ? AND source = 'manual'",
                (target_type, target_id),
            )
        cur = conn.execute(
            """
            INSERT INTO rules (target_type, target_id, action, source, schedule_id, starts_at, ends_at, created_at)
            VALUES (?, ?, ?, 'manual', NULL, ?, ?, ?)
            """,
            (target_type, target_id, action, starts_iso, ends_iso, now_iso),
        )
        parts = [label]
        if is_future:
            parts.append(f"at {starts_iso}")
        if duration_minutes:
            parts.append(f"for {duration_minutes}m")
        elif ends_iso:
            parts.append(f"until {ends_iso}")
        log_audit(conn, actor, f"{target_type}_{action}", " ".join(parts))
        return int(cur.lastrowid), starts_iso, ends_iso, is_future

    def _clear_manual_rules(
        conn,
        target_type: str,
        target_id: int,
        actor: str,
        label: str,
        pending_only: bool = False,
    ) -> int:
        if pending_only:
            now_iso = utc_now_iso()
            cur = conn.execute(
                "DELETE FROM rules WHERE target_type = ? AND target_id = ? AND source = 'manual' AND starts_at > ?",
                (target_type, target_id, now_iso),
            )
            log_audit(conn, actor, f"{target_type}_clear_pending", label)
        else:
            cur = conn.execute(
                "DELETE FROM rules WHERE target_type = ? AND target_id = ? AND source = 'manual'",
                (target_type, target_id),
            )
            log_audit(conn, actor, f"{target_type}_clear", label)
        return cur.rowcount

    def _reconcile_sync() -> None:
        reconciler.reconcile_once()
        reconciler.trigger_now()

    @app.get("/api/health")
    def health() -> dict:
        return {"ok": True, "enforcer": reconciler.status()}

    @app.get("/api/state", dependencies=[Depends(require_auth)])
    def get_state() -> dict:
        now_utc = datetime.now(timezone.utc)
        with db.connect() as conn:
            dev_records, group_records, rule_records, sched_records = load_snapshot_from_db(conn)
            resolved_devs = resolve_all_devices(
                dev_records, group_records, rule_records, sched_records, now_utc
            )
            resolved_groups = resolve_groups(group_records, rule_records, sched_records, now_utc)

            raw_devs = {
                int(r["id"]): dict(r)
                for r in conn.execute("SELECT * FROM devices ORDER BY id").fetchall()
            }
            enforce_rows = {
                int(r["device_id"]): dict(r)
                for r in conn.execute("SELECT * FROM enforcement_state").fetchall()
            }
            audit_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, ts, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT 40"
                ).fetchall()
            ]

        active_manual_targets = {
            (r.target_type, r.target_id)
            for r in rule_records
            if r.source == "manual" and is_rule_active(r, now_utc)
        }

        enforcement = reconciler.enforcement_status()

        devices_out = []
        for d in dev_records:
            raw = raw_devs[d.id]
            st = resolved_devs[d.id]
            enf = enforce_rows.get(d.id)
            pend = pick_pending_rule(rule_records, "device", d.id, now_utc)
            devices_out.append(
                {
                    "id": d.id,
                    "mac": d.mac,
                    "name": d.name,
                    "hostname": raw["hostname"],
                    "vendor": raw["vendor"],
                    "last_ip": d.last_ip,
                    "connection_type": raw["connection_type"],
                    "active": bool(raw["active"]),
                    "last_seen": raw["last_seen"],
                    "protected": d.protected,
                    "favorite": bool(raw["favorite"]),
                    "group_ids": list(d.group_ids),
                    "unassigned": (len(d.group_ids) == 0 and not d.protected),
                    "blocked": st.blocked,
                    "reason": st.reason,
                    "source": st.source,
                    "ends_at": format_utc_iso(st.ends_at) if st.ends_at else None,
                    "has_manual_override": ("device", d.id) in active_manual_targets,
                    "pending_rule": (
                        {
                            "id": pend.id,
                            "action": pend.action,
                            "starts_at": format_utc_iso(pend.starts_at),
                            "ends_at": format_utc_iso(pend.ends_at) if pend.ends_at else None,
                        }
                        if pend
                        else None
                    ),
                    "enforced_blocked": bool(enf["blocked"]) if enf else False,
                    "enforced_since": enf["since"] if enf else None,
                    # Is the pause actually in effect on the network? None when not paused.
                    "enforcement": (
                        enforcement.get(d.id, {"code": "pending", "ip": d.last_ip})
                        if st.blocked and not d.protected
                        else None
                    ),
                }
            )

        dev_name_map = {d.id: d.name for d in dev_records}
        group_name_map = {g.id: g.name for g in group_records}

        groups_out = []
        for g in group_records:
            gst = resolved_groups[g.id]
            pend = pick_pending_rule(rule_records, "group", g.id, now_utc)
            if g.is_system:
                members = [d for d in dev_records if not d.protected]
            else:
                members = [d for d in dev_records if g.id in d.group_ids]
            blocked_members = sum(1 for d in members if resolved_devs[d.id].blocked)
            groups_out.append(
                {
                    "id": g.id,
                    "name": g.name,
                    "is_system": g.is_system,
                    "device_ids": [d.id for d in members],
                    "member_count": len(members),
                    "blocked_count": blocked_members,
                    "action": gst.action,
                    "reason": gst.reason,
                    "source": gst.source,
                    "ends_at": format_utc_iso(gst.ends_at) if gst.ends_at else None,
                    "has_manual_override": ("group", g.id) in active_manual_targets,
                    "pending_rule": (
                        {
                            "id": pend.id,
                            "action": pend.action,
                            "starts_at": format_utc_iso(pend.starts_at),
                            "ends_at": format_utc_iso(pend.ends_at) if pend.ends_at else None,
                        }
                        if pend
                        else None
                    ),
                }
            )

        schedules_out = [
            {
                "id": s.id,
                "name": s.name,
                "target_type": s.target_type,
                "target_id": s.target_id,
                "target_name": (
                    group_name_map.get(s.target_id, f"Group #{s.target_id}")
                    if s.target_type == "group"
                    else dev_name_map.get(s.target_id, f"Device #{s.target_id}")
                ),
                "days_mask": s.days_mask,
                "start_local": s.start_local,
                "end_local": s.end_local,
                "tz": s.tz,
                "enabled": s.enabled,
            }
            for s in sched_records
        ]

        return {
            "server_time_utc": format_utc_iso(now_utc),
            "timezone": settings.timezone,
            "enforcer": reconciler.status(),
            "devices": devices_out,
            "groups": groups_out,
            "schedules": schedules_out,
            "audit": audit_rows,
        }

    @app.post("/api/devices", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_auth)])
    def create_device(payload: DeviceCreate) -> dict:
        mac = normalize_mac(payload.mac)
        if not is_valid_unicast_mac(mac):
            raise HTTPException(
                status_code=400,
                detail="Invalid MAC address (expected a unicast aa:bb:cc:dd:ee:ff address)",
            )
        last_ip = _validate_lan_ip(payload.last_ip)
        now_iso = utc_now_iso()
        name = payload.name.strip() or f"Device {mac[-5:].upper()}"
        with db.connect() as conn:
            existing = conn.execute("SELECT id FROM devices WHERE mac = ?", (mac,)).fetchone()
            if existing:
                raise HTTPException(status_code=409, detail="Device with this MAC already exists")
            cur = conn.execute(
                """
                INSERT INTO devices (mac, name, hostname, last_ip, connection_type, active, last_seen, protected, favorite)
                VALUES (?, ?, '', ?, 'Manual', 1, ?, ?, ?)
                """,
                (
                    mac,
                    name,
                    last_ip,
                    now_iso,
                    1 if payload.protected else 0,
                    1 if payload.favorite else 0,
                ),
            )
            dev_id = int(cur.lastrowid)
            log_audit(conn, "ui", "device_create", f"{name} ({mac})")
        _reconcile_sync()
        return {"id": dev_id, "mac": mac, "name": name}

    @app.patch("/api/devices/{device_id}", dependencies=[Depends(require_auth)])
    def update_device(device_id: int, payload: DeviceUpdate) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Device not found")

            new_name = payload.name.strip() if payload.name is not None else row["name"]
            new_protected = (
                (1 if payload.protected else 0)
                if payload.protected is not None
                else int(row["protected"])
            )
            new_favorite = (
                (1 if payload.favorite else 0)
                if payload.favorite is not None
                else int(row["favorite"])
            )
            conn.execute(
                "UPDATE devices SET name = ?, protected = ?, favorite = ? WHERE id = ?",
                (new_name, new_protected, new_favorite, device_id),
            )

            if payload.group_ids is not None:
                valid_gids = {
                    int(r["id"])
                    for r in conn.execute("SELECT id FROM groups WHERE is_system = 0").fetchall()
                }
                conn.execute("DELETE FROM device_groups WHERE device_id = ?", (device_id,))
                for gid in sorted(set(payload.group_ids)):
                    if gid in valid_gids:
                        conn.execute(
                            "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                            (device_id, gid),
                        )

            log_audit(conn, "ui", "device_update", f"{new_name} (#{device_id})")
        _reconcile_sync()
        return {"ok": True}

    @app.delete("/api/devices/{device_id}", dependencies=[Depends(require_auth)])
    def delete_device(device_id: int) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Device not found")
            if bool(row["protected"]):
                raise HTTPException(
                    status_code=400, detail="Cannot delete a protected device. Unprotect it first."
                )
            conn.execute(
                "DELETE FROM rules WHERE target_type = 'device' AND target_id = ?", (device_id,)
            )
            conn.execute(
                "DELETE FROM schedules WHERE target_type = 'device' AND target_id = ?", (device_id,)
            )
            conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
            log_audit(conn, "ui", "device_delete", f"{row['name']} ({row['mac']})")
        _reconcile_sync()
        return {"ok": True}

    @app.post("/api/devices/{device_id}/rule", dependencies=[Depends(require_auth)])
    def set_device_rule(device_id: int, payload: RuleRequest) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Device not found")
            if payload.action == "block" and bool(row["protected"]):
                raise HTTPException(
                    status_code=400,
                    detail="Cannot block a protected device. Unprotect it first if intended.",
                )
            label = str(row["name"] or row["hostname"] or row["mac"])
            rule_id, starts_iso, ends_iso, is_future = _insert_manual_rule(
                conn,
                "device",
                device_id,
                payload.action,
                payload.duration_minutes,
                "ui",
                label,
                starts_at=payload.starts_at,
                ends_at=payload.ends_at,
            )
        _reconcile_sync()
        return {
            "ok": True,
            "rule_id": rule_id,
            "starts_at": starts_iso,
            "ends_at": ends_iso,
            "scheduled": is_future,
        }

    @app.delete("/api/devices/{device_id}/rules", dependencies=[Depends(require_auth)])
    def clear_device_rules(
        device_id: int,
        pending_only: bool = Query(default=False),
    ) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Device not found")
            label = str(row["name"] or row["hostname"] or row["mac"])
            deleted = _clear_manual_rules(
                conn, "device", device_id, "ui", label, pending_only=pending_only
            )
        _reconcile_sync()
        return {"ok": True, "cleared": deleted}

    @app.put("/api/favorites", dependencies=[Depends(require_auth)])
    def set_favorites(payload: FavoritesUpdate) -> dict:
        fav_ids = sorted(set(payload.device_ids))
        with db.connect() as conn:
            conn.execute("UPDATE devices SET favorite = 0")
            if fav_ids:
                placeholders = ",".join("?" for _ in fav_ids)
                conn.execute(
                    f"UPDATE devices SET favorite = 1 WHERE id IN ({placeholders})",
                    tuple(fav_ids),
                )
            log_audit(conn, "ui", "favorites_update", f"count={len(fav_ids)}")
        return {"ok": True, "device_ids": fav_ids}

    @app.post("/api/groups", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_auth)])
    def create_group(payload: GroupCreate) -> dict:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Group name cannot be empty")
        with db.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM groups WHERE LOWER(name) = LOWER(?)", (name,)
            ).fetchone()
            if existing:
                raise HTTPException(status_code=409, detail="Group name already exists")
            cur = conn.execute("INSERT INTO groups (name, is_system) VALUES (?, 0)", (name,))
            group_id = int(cur.lastrowid)
            for dev_id in _existing_device_ids(conn, payload.device_ids):
                conn.execute(
                    "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                    (dev_id, group_id),
                )
            log_audit(conn, "ui", "group_create", name)
        _reconcile_sync()
        return {"id": group_id, "name": name}

    @app.patch("/api/groups/{group_id}", dependencies=[Depends(require_auth)])
    def update_group(group_id: int, payload: GroupUpdate) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Group not found")
            if bool(row["is_system"]):
                raise HTTPException(status_code=400, detail="System group cannot be edited")

            new_name = (
                _require_name(payload.name, "Group") if payload.name is not None else str(row["name"])
            )
            if payload.name is not None:
                dup = conn.execute(
                    "SELECT id FROM groups WHERE LOWER(name) = LOWER(?) AND id != ?",
                    (new_name, group_id),
                ).fetchone()
                if dup:
                    raise HTTPException(status_code=409, detail="Another group already has that name")
                conn.execute("UPDATE groups SET name = ? WHERE id = ?", (new_name, group_id))

            if payload.device_ids is not None:
                conn.execute("DELETE FROM device_groups WHERE group_id = ?", (group_id,))
                for dev_id in _existing_device_ids(conn, payload.device_ids):
                    conn.execute(
                        "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                        (dev_id, group_id),
                    )
            log_audit(conn, "ui", "group_update", new_name)
        _reconcile_sync()
        return {"ok": True}

    @app.delete("/api/groups/{group_id}", dependencies=[Depends(require_auth)])
    def delete_group(group_id: int) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Group not found")
            if bool(row["is_system"]):
                raise HTTPException(status_code=400, detail="System group cannot be deleted")
            conn.execute(
                "DELETE FROM rules WHERE target_type = 'group' AND target_id = ?", (group_id,)
            )
            conn.execute(
                "DELETE FROM schedules WHERE target_type = 'group' AND target_id = ?", (group_id,)
            )
            conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))
            log_audit(conn, "ui", "group_delete", str(row["name"]))
        _reconcile_sync()
        return {"ok": True}

    @app.post("/api/groups/{group_id}/devices/{device_id}", dependencies=[Depends(require_auth)])
    def add_device_to_group(group_id: int, device_id: int) -> dict:
        with db.connect() as conn:
            grp = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if not grp or bool(grp["is_system"]):
                raise HTTPException(status_code=400, detail="Invalid or system group")
            dev = conn.execute("SELECT id FROM devices WHERE id = ?", (device_id,)).fetchone()
            if not dev:
                raise HTTPException(status_code=404, detail="Device not found")
            conn.execute(
                "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                (device_id, group_id),
            )
        _reconcile_sync()
        return {"ok": True}

    @app.delete("/api/groups/{group_id}/devices/{device_id}", dependencies=[Depends(require_auth)])
    def remove_device_from_group(group_id: int, device_id: int) -> dict:
        with db.connect() as conn:
            conn.execute(
                "DELETE FROM device_groups WHERE device_id = ? AND group_id = ?",
                (device_id, group_id),
            )
        _reconcile_sync()
        return {"ok": True}

    @app.post("/api/groups/{group_id}/rule", dependencies=[Depends(require_auth)])
    def set_group_rule(group_id: int, payload: RuleRequest) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Group not found")
            rule_id, starts_iso, ends_iso, is_future = _insert_manual_rule(
                conn,
                "group",
                group_id,
                payload.action,
                payload.duration_minutes,
                "ui",
                str(row["name"]),
                starts_at=payload.starts_at,
                ends_at=payload.ends_at,
            )
        _reconcile_sync()
        return {
            "ok": True,
            "rule_id": rule_id,
            "starts_at": starts_iso,
            "ends_at": ends_iso,
            "scheduled": is_future,
        }

    @app.delete("/api/groups/{group_id}/rules", dependencies=[Depends(require_auth)])
    def clear_group_rules(
        group_id: int,
        pending_only: bool = Query(default=False),
    ) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Group not found")
            deleted = _clear_manual_rules(
                conn, "group", group_id, "ui", str(row["name"]), pending_only=pending_only
            )
        _reconcile_sync()
        return {"ok": True, "cleared": deleted}

    @app.post("/api/schedules", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_auth)])
    def create_schedule(payload: ScheduleCreate) -> dict:
        sched_name = _require_name(payload.name, "Schedule")
        start_local = _validate_hhmm(payload.start_local)
        end_local = _validate_hhmm(payload.end_local)
        tz_name = _validate_tz(payload.tz or settings.timezone)
        with db.connect() as conn:
            table = "groups" if payload.target_type == "group" else "devices"
            exists = conn.execute(
                f"SELECT id FROM {table} WHERE id = ?", (payload.target_id,)
            ).fetchone()
            if not exists:
                raise HTTPException(status_code=404, detail=f"Target {payload.target_type} not found")
            cur = conn.execute(
                """
                INSERT INTO schedules (name, target_type, target_id, days_mask, start_local, end_local, tz, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sched_name,
                    payload.target_type,
                    payload.target_id,
                    payload.days_mask,
                    start_local,
                    end_local,
                    tz_name,
                    1 if payload.enabled else 0,
                    utc_now_iso(),
                ),
            )
            sched_id = int(cur.lastrowid)
            log_audit(
                conn,
                "ui",
                "schedule_create",
                f"{sched_name} ({start_local}-{end_local})",
            )
        _reconcile_sync()
        return {"id": sched_id}

    @app.patch("/api/schedules/{schedule_id}", dependencies=[Depends(require_auth)])
    def update_schedule(schedule_id: int, payload: ScheduleUpdate) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Schedule not found")
            name = (
                _require_name(payload.name, "Schedule") if payload.name is not None else str(row["name"])
            )
            days_mask = payload.days_mask if payload.days_mask is not None else int(row["days_mask"])
            start_local = (
                _validate_hhmm(payload.start_local)
                if payload.start_local is not None
                else str(row["start_local"])
            )
            end_local = (
                _validate_hhmm(payload.end_local)
                if payload.end_local is not None
                else str(row["end_local"])
            )
            tz_name = _validate_tz(payload.tz) if payload.tz is not None else str(row["tz"])
            enabled = (
                (1 if payload.enabled else 0)
                if payload.enabled is not None
                else int(row["enabled"])
            )
            conn.execute(
                """
                UPDATE schedules
                SET name = ?, days_mask = ?, start_local = ?, end_local = ?, tz = ?, enabled = ?
                WHERE id = ?
                """,
                (name, days_mask, start_local, end_local, tz_name, enabled, schedule_id),
            )
            log_audit(conn, "ui", "schedule_update", f"{name} (enabled={bool(enabled)})")
        _reconcile_sync()
        return {"ok": True}

    @app.delete("/api/schedules/{schedule_id}", dependencies=[Depends(require_auth)])
    def delete_schedule(schedule_id: int) -> dict:
        with db.connect() as conn:
            row = conn.execute("SELECT name FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Schedule not found")
            conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
            log_audit(conn, "ui", "schedule_delete", str(row["name"]))
        _reconcile_sync()
        return {"ok": True}

    @app.post("/api/discover", dependencies=[Depends(require_auth)])
    def trigger_discovery() -> dict:
        count, source = reconciler.discover_once()
        _reconcile_sync()
        return {"ok": True, "discovered": count, "source": source}

    @app.post("/api/panic/release-all", dependencies=[Depends(require_auth)])
    def panic_release_all(
        disable_schedules: bool = Query(default=False),
        payload: PanicRequest | None = None,
    ) -> dict:
        should_disable = disable_schedules or (payload.disable_schedules if payload else False)
        with db.connect() as conn:
            cur = conn.execute("DELETE FROM rules WHERE source = 'manual' AND action = 'block'")
            cleared_rules = cur.rowcount
            disabled_scheds = 0
            if should_disable:
                scur = conn.execute("UPDATE schedules SET enabled = 0 WHERE enabled = 1")
                disabled_scheds = scur.rowcount
            log_audit(
                conn,
                "panic",
                "release_all",
                f"cleared_rules={cleared_rules} disabled_schedules={disabled_scheds}",
            )
        active_enforcer.release_all()
        _reconcile_sync()
        return {
            "ok": True,
            "cleared_rules": cleared_rules,
            "disabled_schedules": disabled_scheds,
        }

    @app.post(
        "/api/shortcuts/group/{group_name}/{action}",
        dependencies=[Depends(require_auth)],
    )
    def shortcut_group(
        group_name: str,
        action: Literal["block", "allow", "clear"],
        minutes: int | None = Query(default=None, ge=1, le=60 * 24 * 30),
    ) -> dict:
        with db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM groups WHERE LOWER(name) = LOWER(?)", (group_name.strip(),)
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Group {group_name!r} not found")
            gid = int(row["id"])
            gname = str(row["name"])
            if action == "clear":
                _clear_manual_rules(conn, "group", gid, "shortcut", gname)
            else:
                _insert_manual_rule(conn, "group", gid, action, minutes, "shortcut", gname)
        _reconcile_sync()
        return {"ok": True, "group": gname, "action": action, "minutes": minutes}

    @app.post(
        "/api/shortcuts/device/{device_name}/{action}",
        dependencies=[Depends(require_auth)],
    )
    def shortcut_device(
        device_name: str,
        action: Literal["block", "allow", "clear"],
        minutes: int | None = Query(default=None, ge=1, le=60 * 24 * 30),
    ) -> dict:
        needle = device_name.strip()
        with db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM devices
                WHERE LOWER(name) = LOWER(?) OR LOWER(hostname) = LOWER(?)
                LIMIT 1
                """,
                (needle, needle),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Device {device_name!r} not found")
            if action == "block" and bool(row["protected"]):
                raise HTTPException(status_code=400, detail="Cannot block a protected device")
            did = int(row["id"])
            dname = str(row["name"] or row["hostname"] or row["mac"])
            if action == "clear":
                _clear_manual_rules(conn, "device", did, "shortcut", dname)
            else:
                _insert_manual_rule(conn, "device", did, action, minutes, "shortcut", dname)
        _reconcile_sync()
        return {"ok": True, "device": dname, "action": action, "minutes": minutes}

    if active_oauth is not None:
        app.include_router(active_oauth.build_router())
    app.include_router(
        build_mcp_router(
            db=db,
            enforcer=active_enforcer,
            reconciler=reconciler,
            settings=settings,
            static_token_hash=static_mcp_hash,
            oauth_server=active_oauth,
        )
    )

    if STATIC_DIR.is_dir():
        app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")

    return app


app = create_app()
