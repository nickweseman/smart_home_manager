"""Streamable HTTP Model Context Protocol (MCP) server for Smart Home Manager.

Mounted at `/mcp` on the main FastAPI app with dual authentication:
- Static scrypt-hashed bearer token (`data/mcp_token_hash.txt` or `SHM_MCP_TOKEN_HASH`)
- OAuth 2.1 HS256 JWT access tokens (`app.mcp_oauth.OAuthServer`)

Server-side scope enforcement:
- Read-only tools are explicitly listed in `READ_TOOLS` (`wifi:read`).
- Every other tool requires `wifi:write` (fails closed).
- `protected` devices can never be paused, deleted, or unprotected via MCP.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.config import Settings, normalize_mac
from app.db import Database, format_utc_iso, log_audit, utc_now_iso
from app.enforcers import BaseEnforcer
from app.mcp_auth import (
    AttemptLimiter,
    McpPrincipal,
    ParsedScryptHash,
    SCOPE_READ,
    SCOPE_WRITE,
    authenticate_mcp_token,
    get_client_ip,
    looks_like_jwt,
    parse_authorization_header,
)
from app.mcp_oauth import OAuthServer
from app.reconciler import Reconciler
from app.resolver import (
    is_rule_active,
    load_snapshot_from_db,
    pick_pending_rule,
    resolve_all_devices,
    resolve_groups,
    resolve_manual_rule_window,
)

logger = logging.getLogger("shm.mcp")

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS: frozenset[str] = frozenset(
    {"2025-11-25", PROTOCOL_VERSION, "2025-03-26", "2024-11-05"}
)

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

HHMM_RE = re.compile(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$", re.ASCII)
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

READ_TOOLS: frozenset[str] = frozenset(
    {
        "get_status",
        "list_devices",
        "list_groups",
        "list_schedules",
        "get_audit_log",
    }
)


def scope_for_tool(name: str) -> str:
    """Fail-closed scope mapping: anything not explicitly in READ_TOOLS requires wifi:write."""
    return SCOPE_READ if name in READ_TOOLS else SCOPE_WRITE


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_ok(payload: Any) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _tool_err(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _format_days_mask(mask: int) -> list[str]:
    return [DAY_NAMES[i] for i in range(7) if mask & (1 << i)]


def _validate_duration(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError("duration_minutes must be an integer between 1 and 43200.")
    if raw < 1 or raw > 60 * 24 * 30:
        raise ValueError("duration_minutes must be between 1 and 43200 (30 days).")
    return raw


def _validate_hhmm(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not HHMM_RE.match(value.strip()):
        raise ValueError(f"{field_name} must be 24-hour HH:MM (e.g. '21:00').")
    return value.strip()


def _validate_tz(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("tz must be a valid IANA timezone (e.g. 'America/Chicago').")
    cleaned = value.strip()
    try:
        ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise ValueError(f"Unknown IANA timezone: {value!r}") from exc
    return cleaned


def _validate_days_mask(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 127:
        raise ValueError("days_mask must be an integer between 1 and 127 (Mon=1..Sun=64).")
    return value


TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_status",
        "description": "Get Smart Home Manager overview: enforcer status, currently paused groups and devices, enforcement status, and counts.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_devices",
        "description": "List LAN devices with effective pause state, enforcement badge, group memberships, vendor, and IP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "active_only": {"type": "boolean", "description": "Only return devices marked active on last discovery."},
                "blocked_only": {"type": "boolean", "description": "Only return currently paused/blocked devices."},
                "favorites_only": {"type": "boolean", "description": "Only return favorite devices."},
                "group": {"type": ["string", "integer"], "description": "Filter by group name or group id."},
                "search": {"type": "string", "description": "Case-insensitive substring match against name, hostname, vendor, MAC, or IP."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_groups",
        "description": "List all device groups (including built-in 'Everyone') with member counts, blocked counts, active rules, and member names.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_schedules",
        "description": "List all recurring pause schedules (bedtime/homework windows) with target names, days, local start/end times, and enabled state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_audit_log",
        "description": "Read recent audit log entries (pauses, unpauses, group/schedule edits, IP changes, panic releases).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 40},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pause_group",
        "description": "Pause internet access for all non-protected devices in a group — immediately or starting at a one-off future time (without creating a recurring schedule).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": ["string", "integer"], "description": "Group name (case-insensitive) or group id."},
                "starts_at": {"type": "string", "description": "Optional one-off start time: 24-hour local HH:MM (next upcoming occurrence, e.g. '20:00' for 8pm) or ISO-8601 timestamp. Omit to start now."},
                "ends_at": {"type": "string", "description": "Optional end time: 24-hour local HH:MM (wraps overnight if <= starts_at, e.g. '07:00') or ISO-8601. Mutually exclusive with duration_minutes."},
                "duration_minutes": {"type": "integer", "minimum": 1, "maximum": 43200, "description": "Optional auto-expiry duration in minutes (measured from starts_at)."},
            },
            "required": ["group"],
            "additionalProperties": False,
        },
    },
    {
        "name": "unpause_group",
        "description": "Allow internet access for a group (overrides active schedules on that group; immediate or one-off scheduled).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": ["string", "integer"], "description": "Group name (case-insensitive) or group id."},
                "starts_at": {"type": "string", "description": "Optional one-off start time: 24-hour local HH:MM or ISO-8601. Omit to start now."},
                "ends_at": {"type": "string", "description": "Optional end time: 24-hour local HH:MM or ISO-8601. Mutually exclusive with duration_minutes."},
                "duration_minutes": {"type": "integer", "minimum": 1, "maximum": 43200, "description": "Optional override duration in minutes (measured from starts_at)."},
            },
            "required": ["group"],
            "additionalProperties": False,
        },
    },
    {
        "name": "clear_group_override",
        "description": "Clear manual pause/allow overrides (active and/or pending one-off scheduled) on a group so recurring schedules or default allow take effect.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": ["string", "integer"], "description": "Group name (case-insensitive) or group id."},
                "pending_only": {"type": "boolean", "default": False, "description": "If true, cancel only future pending one-off rules without disturbing an active rule."},
            },
            "required": ["group"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pause_device",
        "description": "Pause internet access for a single non-protected device — immediately or starting at a one-off future time (without creating a recurring schedule). Beats group rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": ["string", "integer"], "description": "Device id, exact name, hostname, or MAC address."},
                "starts_at": {"type": "string", "description": "Optional one-off start time: 24-hour local HH:MM (next upcoming occurrence, e.g. '20:00') or ISO-8601. Omit to start now."},
                "ends_at": {"type": "string", "description": "Optional end time: 24-hour local HH:MM (wraps overnight if <= starts_at) or ISO-8601. Mutually exclusive with duration_minutes."},
                "duration_minutes": {"type": "integer", "minimum": 1, "maximum": 43200, "description": "Optional auto-expiry duration in minutes (measured from starts_at)."},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "unpause_device",
        "description": "Allow internet access for a single device (beats paused groups and schedules; immediate or one-off scheduled).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": ["string", "integer"], "description": "Device id, exact name, hostname, or MAC address."},
                "starts_at": {"type": "string", "description": "Optional one-off start time: 24-hour local HH:MM or ISO-8601. Omit to start now."},
                "ends_at": {"type": "string", "description": "Optional end time: 24-hour local HH:MM or ISO-8601. Mutually exclusive with duration_minutes."},
                "duration_minutes": {"type": "integer", "minimum": 1, "maximum": 43200, "description": "Optional override duration in minutes (measured from starts_at)."},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "clear_device_override",
        "description": "Clear manual pause/allow overrides (active and/or pending one-off scheduled) on a device so its groups/schedules decide.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": ["string", "integer"], "description": "Device id, exact name, hostname, or MAC address."},
                "pending_only": {"type": "boolean", "default": False, "description": "If true, cancel only future pending one-off rules without disturbing an active rule."},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "create_group",
        "description": "Create a new custom device group.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 60},
                "device_ids": {"type": "array", "items": {"type": "integer"}, "description": "Optional initial member device IDs."},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_group",
        "description": "Rename a custom group or change its member devices (cannot edit system group 'Everyone').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": ["string", "integer"], "description": "Group name or id."},
                "name": {"type": "string", "minLength": 1, "maxLength": 60, "description": "New group name."},
                "device_ids": {"type": "array", "items": {"type": "integer"}, "description": "Replace full member list with these device IDs."},
                "add_device_ids": {"type": "array", "items": {"type": "integer"}, "description": "Add these device IDs to the group."},
                "remove_device_ids": {"type": "array", "items": {"type": "integer"}, "description": "Remove these device IDs from the group."},
            },
            "required": ["group"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_group",
        "description": "Delete a custom group and its rules/schedules (cannot delete system group 'Everyone').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": ["string", "integer"], "description": "Group name or id."},
            },
            "required": ["group"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_device",
        "description": "Update a device's friendly name, favorite flag, or group memberships. Note: protected status is immutable via MCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": ["string", "integer"], "description": "Device id, exact name, hostname, or MAC address."},
                "name": {"type": "string", "maxLength": 80},
                "favorite": {"type": "boolean"},
                "group_ids": {"type": "array", "items": {"type": "integer"}, "description": "Replace custom group memberships."},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_device",
        "description": "Delete a non-protected device and its rules/schedules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": ["string", "integer"], "description": "Device id, exact name, hostname, or MAC address."},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "create_schedule",
        "description": "Create a recurring pause schedule for a group or device. days_mask: Mon=1, Tue=2, Wed=4, Thu=8, Fri=16, Sat=32, Sun=64 (127=every day, 31=Mon-Fri, 96=Sat-Sun).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 80},
                "target_type": {"type": "string", "enum": ["group", "device"]},
                "target_id": {"type": "integer"},
                "days_mask": {"type": "integer", "minimum": 1, "maximum": 127, "default": 127},
                "start_local": {"type": "string", "description": "24-hour HH:MM start time (e.g. '21:00')."},
                "end_local": {"type": "string", "description": "24-hour HH:MM end time (e.g. '07:00'; supports overnight wrap)."},
                "tz": {"type": "string", "description": "Optional IANA timezone (defaults to server timezone)."},
                "enabled": {"type": "boolean", "default": True},
            },
            "required": ["name", "target_type", "target_id", "start_local", "end_local"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_schedule",
        "description": "Update an existing schedule's name, days, times, timezone, or enabled state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "schedule_id": {"type": "integer"},
                "name": {"type": "string", "minLength": 1, "maxLength": 80},
                "days_mask": {"type": "integer", "minimum": 1, "maximum": 127},
                "start_local": {"type": "string"},
                "end_local": {"type": "string"},
                "tz": {"type": "string"},
                "enabled": {"type": "boolean"},
            },
            "required": ["schedule_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_schedule",
        "description": "Delete a recurring schedule by id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "schedule_id": {"type": "integer"},
            },
            "required": ["schedule_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "trigger_discovery",
        "description": "Run an immediate LAN device discovery scan (BGW320 + ARP sweep) and reconcile enforcement.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "panic_release_all",
        "description": "Emergency release: clears all manual block rules (and optionally disables schedules) and restores ARP immediately.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "disable_schedules": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
]

TOOL_NAMES: frozenset[str] = frozenset(t["name"] for t in TOOLS)


def build_mcp_router(
    *,
    db: Database,
    enforcer: BaseEnforcer,
    reconciler: Reconciler,
    settings: Settings,
    static_token_hash: ParsedScryptHash | None,
    oauth_server: OAuthServer | None,
) -> APIRouter:
    router = APIRouter()
    attempts = AttemptLimiter()

    def _reconcile_sync() -> None:
        reconciler.reconcile_once()
        reconciler.trigger_now()

    def _existing_device_ids(conn, device_ids: list[int]) -> list[int]:
        wanted = sorted({int(x) for x in device_ids})
        if not wanted:
            return []
        placeholders = ",".join("?" for _ in wanted)
        rows = conn.execute(
            f"SELECT id FROM devices WHERE id IN ({placeholders})", tuple(wanted)
        ).fetchall()
        return sorted(int(r["id"]) for r in rows)

    def _resolve_group(conn, ident: Any):
        if isinstance(ident, int) and not isinstance(ident, bool):
            row = conn.execute("SELECT * FROM groups WHERE id = ?", (ident,)).fetchone()
            if not row:
                raise LookupError(f"Group id {ident} not found.")
            return row
        if isinstance(ident, str):
            needle = ident.strip()
            if not needle:
                raise ValueError("Group identifier cannot be empty.")
            if needle.isdigit():
                row = conn.execute("SELECT * FROM groups WHERE id = ?", (int(needle),)).fetchone()
                if row:
                    return row
            row = conn.execute(
                "SELECT * FROM groups WHERE LOWER(name) = LOWER(?)", (needle,)
            ).fetchone()
            if not row:
                names = [
                    str(r["name"])
                    for r in conn.execute("SELECT name FROM groups ORDER BY is_system DESC, name").fetchall()
                ]
                raise LookupError(f"Group {needle!r} not found. Available groups: {', '.join(names)}")
            return row
        raise ValueError("group must be a group name or integer id.")

    def _resolve_device(conn, ident: Any):
        if isinstance(ident, int) and not isinstance(ident, bool):
            row = conn.execute("SELECT * FROM devices WHERE id = ?", (ident,)).fetchone()
            if not row:
                raise LookupError(f"Device id {ident} not found.")
            return row
        if isinstance(ident, str):
            needle = ident.strip()
            if not needle:
                raise ValueError("Device identifier cannot be empty.")
            if needle.isdigit():
                row = conn.execute("SELECT * FROM devices WHERE id = ?", (int(needle),)).fetchone()
                if row:
                    return row
            norm_mac = normalize_mac(needle)
            row = conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,)).fetchone()
            if row:
                return row
            rows = conn.execute(
                "SELECT * FROM devices WHERE LOWER(name) = LOWER(?) OR LOWER(hostname) = LOWER(?)",
                (needle, needle),
            ).fetchall()
            if len(rows) == 1:
                return rows[0]
            if len(rows) > 1:
                candidates = [f"#{r['id']} {r['name']} ({r['mac']})" for r in rows]
                raise ValueError(
                    f"Ambiguous device {needle!r}; specify device id or MAC. Matches: {', '.join(candidates)}"
                )
            # Substring fallback ONLY when unique
            like = f"%{needle.lower()}%"
            partial = conn.execute(
                "SELECT * FROM devices WHERE LOWER(name) LIKE ? OR LOWER(hostname) LIKE ?",
                (like, like),
            ).fetchall()
            if len(partial) == 1:
                return partial[0]
            if len(partial) > 1:
                candidates = [f"#{r['id']} {r['name']} ({r['mac']})" for r in partial[:8]]
                raise ValueError(
                    f"Ambiguous device {needle!r}; specify exact name, id, or MAC. Matches: {', '.join(candidates)}"
                )
            raise LookupError(f"Device {needle!r} not found.")
        raise ValueError("device must be an integer id, name, hostname, or MAC address.")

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
        start_dt, end_dt, is_future = resolve_manual_rule_window(
            starts_at=starts_at,
            ends_at=ends_at,
            duration_minutes=duration_minutes,
            tz_name=settings.timezone,
            now_utc=now,
        )
        starts_iso = format_utc_iso(start_dt)
        ends_iso = format_utc_iso(end_dt) if end_dt is not None else None
        if is_future:
            conn.execute(
                "DELETE FROM rules WHERE target_type = ? AND target_id = ? AND source = 'manual' AND starts_at > ?",
                (target_type, target_id, now_iso),
            )
        else:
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

    def _build_state_snapshot():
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
        active_manual = {
            (r.target_type, r.target_id)
            for r in rule_records
            if r.source == "manual" and is_rule_active(r, now_utc)
        }
        enforcement = reconciler.enforcement_status()
        group_name_by_id = {g.id: g.name for g in group_records}

        devices = []
        for d in dev_records:
            raw = raw_devs[d.id]
            st = resolved_devs[d.id]
            pend = pick_pending_rule(rule_records, "device", d.id, now_utc)
            devices.append(
                {
                    "id": d.id,
                    "name": d.name,
                    "hostname": raw["hostname"],
                    "vendor": raw["vendor"],
                    "mac": d.mac,
                    "last_ip": d.last_ip,
                    "connection_type": raw["connection_type"],
                    "active": bool(raw["active"]),
                    "last_seen": raw["last_seen"],
                    "protected": d.protected,
                    "favorite": bool(raw["favorite"]),
                    "group_ids": list(d.group_ids),
                    "groups": [group_name_by_id[gid] for gid in d.group_ids if gid in group_name_by_id],
                    "blocked": st.blocked,
                    "reason": st.reason,
                    "source": st.source,
                    "ends_at": format_utc_iso(st.ends_at) if st.ends_at else None,
                    "has_manual_override": ("device", d.id) in active_manual,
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
                    "enforcement": (
                        enforcement.get(d.id, {"code": "pending", "ip": d.last_ip})
                        if st.blocked and not d.protected
                        else None
                    ),
                }
            )

        groups = []
        for g in group_records:
            gst = resolved_groups[g.id]
            pend = pick_pending_rule(rule_records, "group", g.id, now_utc)
            members = (
                [d for d in dev_records if not d.protected]
                if g.is_system
                else [d for d in dev_records if g.id in d.group_ids]
            )
            groups.append(
                {
                    "id": g.id,
                    "name": g.name,
                    "is_system": g.is_system,
                    "member_count": len(members),
                    "blocked_count": sum(1 for d in members if resolved_devs[d.id].blocked),
                    "device_ids": [d.id for d in members],
                    "members": [{"id": d.id, "name": d.name} for d in members],
                    "action": gst.action,
                    "reason": gst.reason,
                    "source": gst.source,
                    "ends_at": format_utc_iso(gst.ends_at) if gst.ends_at else None,
                    "has_manual_override": ("group", g.id) in active_manual,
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

        dev_name_by_id = {d.id: d.name for d in dev_records}
        schedules = [
            {
                "id": s.id,
                "name": s.name,
                "target_type": s.target_type,
                "target_id": s.target_id,
                "target_name": (
                    group_name_by_id.get(s.target_id, f"Group #{s.target_id}")
                    if s.target_type == "group"
                    else dev_name_by_id.get(s.target_id, f"Device #{s.target_id}")
                ),
                "days_mask": s.days_mask,
                "days": _format_days_mask(s.days_mask),
                "start_local": s.start_local,
                "end_local": s.end_local,
                "tz": s.tz,
                "enabled": s.enabled,
            }
            for s in sched_records
        ]
        return now_utc, devices, groups, schedules

    def _call_tool(principal: McpPrincipal, name: str, args: dict[str, Any]) -> dict[str, Any]:
        actor = principal.actor
        try:
            if name == "get_status":
                now_utc, devices, groups, schedules = _build_state_snapshot()
                paused_groups = [
                    {
                        "id": g["id"],
                        "name": g["name"],
                        "reason": g["reason"],
                        "ends_at": g["ends_at"],
                        "blocked_count": g["blocked_count"],
                        "member_count": g["member_count"],
                    }
                    for g in groups
                    if g["action"] == "block"
                ]
                blocked_devices = [
                    {
                        "id": d["id"],
                        "name": d["name"],
                        "last_ip": d["last_ip"],
                        "reason": d["reason"],
                        "ends_at": d["ends_at"],
                        "enforcement": d["enforcement"],
                    }
                    for d in devices
                    if d["blocked"]
                ]
                pending_one_off = [
                    {
                        "target_type": "group",
                        "target_id": g["id"],
                        "target_name": g["name"],
                        **g["pending_rule"],
                    }
                    for g in groups
                    if g["pending_rule"]
                ] + [
                    {
                        "target_type": "device",
                        "target_id": d["id"],
                        "target_name": d["name"],
                        **d["pending_rule"],
                    }
                    for d in devices
                    if d["pending_rule"]
                ]
                return _tool_ok(
                    {
                        "server_time_utc": format_utc_iso(now_utc),
                        "timezone": settings.timezone,
                        "enforcer": reconciler.status(),
                        "counts": {
                            "devices": len(devices),
                            "active_devices": sum(1 for d in devices if d["active"]),
                            "blocked_devices": len(blocked_devices),
                            "protected_devices": sum(1 for d in devices if d["protected"]),
                            "groups": len(groups),
                            "schedules": len(schedules),
                            "enabled_schedules": sum(1 for s in schedules if s["enabled"]),
                            "pending_one_off": len(pending_one_off),
                        },
                        "paused_groups": paused_groups,
                        "blocked_devices": blocked_devices,
                        "pending_one_off": pending_one_off,
                    }
                )

            if name == "list_devices":
                _, devices, groups, _ = _build_state_snapshot()
                out = devices
                if args.get("active_only"):
                    out = [d for d in out if d["active"]]
                if args.get("blocked_only"):
                    out = [d for d in out if d["blocked"]]
                if args.get("favorites_only"):
                    out = [d for d in out if d["favorite"]]
                if "group" in args and args["group"] is not None:
                    g_needle = args["group"]
                    matched_group = None
                    for g in groups:
                        if isinstance(g_needle, int) and g["id"] == g_needle:
                            matched_group = g
                            break
                        if isinstance(g_needle, str) and (
                            g["name"].lower() == g_needle.strip().lower()
                            or (g_needle.strip().isdigit() and g["id"] == int(g_needle.strip()))
                        ):
                            matched_group = g
                            break
                    if matched_group is None:
                        return _tool_err(f"Group {g_needle!r} not found.")
                    member_ids = set(matched_group["device_ids"])
                    out = [d for d in out if d["id"] in member_ids]
                if args.get("search"):
                    q = str(args["search"]).strip().lower()
                    out = [
                        d
                        for d in out
                        if q in (d["name"] or "").lower()
                        or q in (d["hostname"] or "").lower()
                        or q in (d["vendor"] or "").lower()
                        or q in (d["mac"] or "").lower()
                        or q in (d["last_ip"] or "").lower()
                    ]
                return _tool_ok({"count": len(out), "devices": out})

            if name == "list_groups":
                _, _, groups, _ = _build_state_snapshot()
                return _tool_ok({"count": len(groups), "groups": groups})

            if name == "list_schedules":
                _, _, _, schedules = _build_state_snapshot()
                return _tool_ok({"count": len(schedules), "schedules": schedules})

            if name == "get_audit_log":
                limit = args.get("limit", 40)
                if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200:
                    return _tool_err("limit must be an integer between 1 and 200.")
                with db.connect() as conn:
                    rows = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT id, ts, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT ?",
                            (limit,),
                        ).fetchall()
                    ]
                return _tool_ok({"count": len(rows), "entries": rows})

            if name in ("pause_group", "unpause_group"):
                action = "block" if name == "pause_group" else "allow"
                duration = _validate_duration(args.get("duration_minutes"))
                starts_at_arg = args.get("starts_at")
                ends_at_arg = args.get("ends_at")
                with db.connect() as conn:
                    grp = _resolve_group(conn, args.get("group"))
                    rule_id, starts_iso, ends_iso, is_future = _insert_manual_rule(
                        conn,
                        "group",
                        int(grp["id"]),
                        action,
                        duration,
                        actor,
                        str(grp["name"]),
                        starts_at=str(starts_at_arg) if starts_at_arg is not None else None,
                        ends_at=str(ends_at_arg) if ends_at_arg is not None else None,
                    )
                _reconcile_sync()
                return _tool_ok(
                    {
                        "ok": True,
                        "group_id": int(grp["id"]),
                        "group": str(grp["name"]),
                        "action": action,
                        "scheduled": is_future,
                        "starts_at": starts_iso,
                        "ends_at": ends_iso,
                        "duration_minutes": duration,
                        "rule_id": rule_id,
                    }
                )

            if name == "clear_group_override":
                pending_only = bool(args.get("pending_only", False))
                with db.connect() as conn:
                    grp = _resolve_group(conn, args.get("group"))
                    cleared = _clear_manual_rules(
                        conn,
                        "group",
                        int(grp["id"]),
                        actor,
                        str(grp["name"]),
                        pending_only=pending_only,
                    )
                _reconcile_sync()
                return _tool_ok(
                    {
                        "ok": True,
                        "group_id": int(grp["id"]),
                        "group": str(grp["name"]),
                        "pending_only": pending_only,
                        "cleared": cleared,
                    }
                )

            if name in ("pause_device", "unpause_device"):
                action = "block" if name == "pause_device" else "allow"
                duration = _validate_duration(args.get("duration_minutes"))
                starts_at_arg = args.get("starts_at")
                ends_at_arg = args.get("ends_at")
                with db.connect() as conn:
                    dev = _resolve_device(conn, args.get("device"))
                    if action == "block" and bool(dev["protected"]):
                        return _tool_err(
                            f"Cannot pause protected device {dev['name']!r} (#{dev['id']})."
                        )
                    label = str(dev["name"] or dev["hostname"] or dev["mac"])
                    rule_id, starts_iso, ends_iso, is_future = _insert_manual_rule(
                        conn,
                        "device",
                        int(dev["id"]),
                        action,
                        duration,
                        actor,
                        label,
                        starts_at=str(starts_at_arg) if starts_at_arg is not None else None,
                        ends_at=str(ends_at_arg) if ends_at_arg is not None else None,
                    )
                _reconcile_sync()
                return _tool_ok(
                    {
                        "ok": True,
                        "device_id": int(dev["id"]),
                        "device": label,
                        "action": action,
                        "scheduled": is_future,
                        "starts_at": starts_iso,
                        "ends_at": ends_iso,
                        "duration_minutes": duration,
                        "rule_id": rule_id,
                    }
                )

            if name == "clear_device_override":
                pending_only = bool(args.get("pending_only", False))
                with db.connect() as conn:
                    dev = _resolve_device(conn, args.get("device"))
                    label = str(dev["name"] or dev["hostname"] or dev["mac"])
                    cleared = _clear_manual_rules(
                        conn,
                        "device",
                        int(dev["id"]),
                        actor,
                        label,
                        pending_only=pending_only,
                    )
                _reconcile_sync()
                return _tool_ok(
                    {
                        "ok": True,
                        "device_id": int(dev["id"]),
                        "device": label,
                        "pending_only": pending_only,
                        "cleared": cleared,
                    }
                )

            if name == "create_group":
                gname = str(args.get("name", "")).strip()
                if not gname or len(gname) > 60:
                    return _tool_err("Group name must be 1..60 characters.")
                raw_ids = args.get("device_ids") or []
                if not isinstance(raw_ids, list):
                    return _tool_err("device_ids must be a list of integers.")
                with db.connect() as conn:
                    existing = conn.execute(
                        "SELECT id FROM groups WHERE LOWER(name) = LOWER(?)", (gname,)
                    ).fetchone()
                    if existing:
                        return _tool_err(f"Group {gname!r} already exists.")
                    cur = conn.execute("INSERT INTO groups (name, is_system) VALUES (?, 0)", (gname,))
                    gid = int(cur.lastrowid)
                    added = _existing_device_ids(conn, raw_ids)
                    for did in added:
                        conn.execute(
                            "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                            (did, gid),
                        )
                    log_audit(conn, actor, "group_create", gname)
                _reconcile_sync()
                return _tool_ok({"ok": True, "id": gid, "name": gname, "device_ids": added})

            if name == "update_group":
                with db.connect() as conn:
                    grp = _resolve_group(conn, args.get("group"))
                    if bool(grp["is_system"]):
                        return _tool_err("System group 'Everyone' cannot be edited.")
                    gid = int(grp["id"])
                    new_name = str(grp["name"])
                    if "name" in args and args["name"] is not None:
                        candidate = str(args["name"]).strip()
                        if not candidate or len(candidate) > 60:
                            return _tool_err("Group name must be 1..60 characters.")
                        dup = conn.execute(
                            "SELECT id FROM groups WHERE LOWER(name) = LOWER(?) AND id != ?",
                            (candidate, gid),
                        ).fetchone()
                        if dup:
                            return _tool_err(f"Another group named {candidate!r} already exists.")
                        conn.execute("UPDATE groups SET name = ? WHERE id = ?", (candidate, gid))
                        new_name = candidate

                    if "device_ids" in args and args["device_ids"] is not None:
                        if not isinstance(args["device_ids"], list):
                            return _tool_err("device_ids must be a list of integers.")
                        conn.execute("DELETE FROM device_groups WHERE group_id = ?", (gid,))
                        for did in _existing_device_ids(conn, args["device_ids"]):
                            conn.execute(
                                "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                                (did, gid),
                            )
                    if "add_device_ids" in args and args["add_device_ids"]:
                        if not isinstance(args["add_device_ids"], list):
                            return _tool_err("add_device_ids must be a list of integers.")
                        for did in _existing_device_ids(conn, args["add_device_ids"]):
                            conn.execute(
                                "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                                (did, gid),
                            )
                    if "remove_device_ids" in args and args["remove_device_ids"]:
                        if not isinstance(args["remove_device_ids"], list):
                            return _tool_err("remove_device_ids must be a list of integers.")
                        for did in [int(x) for x in args["remove_device_ids"]]:
                            conn.execute(
                                "DELETE FROM device_groups WHERE device_id = ? AND group_id = ?",
                                (did, gid),
                            )
                    final_ids = [
                        int(r["device_id"])
                        for r in conn.execute(
                            "SELECT device_id FROM device_groups WHERE group_id = ? ORDER BY device_id",
                            (gid,),
                        ).fetchall()
                    ]
                    log_audit(conn, actor, "group_update", new_name)
                _reconcile_sync()
                return _tool_ok({"ok": True, "id": gid, "name": new_name, "device_ids": final_ids})

            if name == "delete_group":
                with db.connect() as conn:
                    grp = _resolve_group(conn, args.get("group"))
                    if bool(grp["is_system"]):
                        return _tool_err("System group 'Everyone' cannot be deleted.")
                    gid = int(grp["id"])
                    gname = str(grp["name"])
                    conn.execute("DELETE FROM rules WHERE target_type = 'group' AND target_id = ?", (gid,))
                    conn.execute("DELETE FROM schedules WHERE target_type = 'group' AND target_id = ?", (gid,))
                    conn.execute("DELETE FROM groups WHERE id = ?", (gid,))
                    log_audit(conn, actor, "group_delete", gname)
                _reconcile_sync()
                return _tool_ok({"ok": True, "deleted_group": gname, "id": gid})

            if name == "update_device":
                if "protected" in args:
                    return _tool_err("The 'protected' flag is immutable via MCP for safety.")
                with db.connect() as conn:
                    dev = _resolve_device(conn, args.get("device"))
                    did = int(dev["id"])
                    new_name = (
                        str(args["name"]).strip()
                        if "name" in args and args["name"] is not None
                        else str(dev["name"])
                    )
                    if len(new_name) > 80:
                        return _tool_err("Device name must be <= 80 characters.")
                    new_fav = (
                        (1 if bool(args["favorite"]) else 0)
                        if "favorite" in args and args["favorite"] is not None
                        else int(dev["favorite"])
                    )
                    conn.execute(
                        "UPDATE devices SET name = ?, favorite = ? WHERE id = ?",
                        (new_name, new_fav, did),
                    )
                    if "group_ids" in args and args["group_ids"] is not None:
                        if not isinstance(args["group_ids"], list):
                            return _tool_err("group_ids must be a list of integers.")
                        valid_gids = {
                            int(r["id"])
                            for r in conn.execute("SELECT id FROM groups WHERE is_system = 0").fetchall()
                        }
                        conn.execute("DELETE FROM device_groups WHERE device_id = ?", (did,))
                        for gid in sorted({int(x) for x in args["group_ids"]}):
                            if gid in valid_gids:
                                conn.execute(
                                    "INSERT OR IGNORE INTO device_groups (device_id, group_id) VALUES (?, ?)",
                                    (did, gid),
                                )
                    log_audit(conn, actor, "device_update", f"{new_name} (#{did})")
                _reconcile_sync()
                return _tool_ok({"ok": True, "id": did, "name": new_name, "favorite": bool(new_fav)})

            if name == "delete_device":
                with db.connect() as conn:
                    dev = _resolve_device(conn, args.get("device"))
                    if bool(dev["protected"]):
                        return _tool_err(
                            f"Cannot delete protected device {dev['name']!r} (#{dev['id']})."
                        )
                    did = int(dev["id"])
                    conn.execute("DELETE FROM rules WHERE target_type = 'device' AND target_id = ?", (did,))
                    conn.execute("DELETE FROM schedules WHERE target_type = 'device' AND target_id = ?", (did,))
                    conn.execute("DELETE FROM devices WHERE id = ?", (did,))
                    log_audit(conn, actor, "device_delete", f"{dev['name']} ({dev['mac']})")
                _reconcile_sync()
                return _tool_ok({"ok": True, "deleted_device": str(dev["name"]), "id": did})

            if name == "create_schedule":
                sname = str(args.get("name", "")).strip()
                if not sname or len(sname) > 80:
                    return _tool_err("Schedule name must be 1..80 characters.")
                target_type = str(args.get("target_type", "")).strip()
                if target_type not in ("group", "device"):
                    return _tool_err("target_type must be 'group' or 'device'.")
                target_id = args.get("target_id")
                if isinstance(target_id, bool) or not isinstance(target_id, int):
                    return _tool_err("target_id must be an integer.")
                days_mask = _validate_days_mask(args.get("days_mask", 127))
                start_local = _validate_hhmm(args.get("start_local"), "start_local")
                end_local = _validate_hhmm(args.get("end_local"), "end_local")
                tz_name = _validate_tz(args.get("tz") or settings.timezone)
                enabled = bool(args.get("enabled", True))
                with db.connect() as conn:
                    table = "groups" if target_type == "group" else "devices"
                    exists = conn.execute(f"SELECT id FROM {table} WHERE id = ?", (target_id,)).fetchone()
                    if not exists:
                        return _tool_err(f"Target {target_type} #{target_id} not found.")
                    cur = conn.execute(
                        """
                        INSERT INTO schedules (name, target_type, target_id, days_mask, start_local, end_local, tz, enabled, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            sname,
                            target_type,
                            target_id,
                            days_mask,
                            start_local,
                            end_local,
                            tz_name,
                            1 if enabled else 0,
                            utc_now_iso(),
                        ),
                    )
                    sid = int(cur.lastrowid)
                    log_audit(conn, actor, "schedule_create", f"{sname} ({start_local}-{end_local})")
                _reconcile_sync()
                return _tool_ok(
                    {
                        "ok": True,
                        "id": sid,
                        "name": sname,
                        "days": _format_days_mask(days_mask),
                        "start_local": start_local,
                        "end_local": end_local,
                        "tz": tz_name,
                        "enabled": enabled,
                    }
                )

            if name == "update_schedule":
                sid = args.get("schedule_id")
                if isinstance(sid, bool) or not isinstance(sid, int):
                    return _tool_err("schedule_id must be an integer.")
                with db.connect() as conn:
                    row = conn.execute("SELECT * FROM schedules WHERE id = ?", (sid,)).fetchone()
                    if not row:
                        return _tool_err(f"Schedule #{sid} not found.")
                    sname = (
                        str(args["name"]).strip()
                        if "name" in args and args["name"] is not None
                        else str(row["name"])
                    )
                    if not sname or len(sname) > 80:
                        return _tool_err("Schedule name must be 1..80 characters.")
                    days_mask = (
                        _validate_days_mask(args["days_mask"])
                        if "days_mask" in args and args["days_mask"] is not None
                        else int(row["days_mask"])
                    )
                    start_local = (
                        _validate_hhmm(args["start_local"], "start_local")
                        if "start_local" in args and args["start_local"] is not None
                        else str(row["start_local"])
                    )
                    end_local = (
                        _validate_hhmm(args["end_local"], "end_local")
                        if "end_local" in args and args["end_local"] is not None
                        else str(row["end_local"])
                    )
                    tz_name = (
                        _validate_tz(args["tz"])
                        if "tz" in args and args["tz"] is not None
                        else str(row["tz"])
                    )
                    enabled = (
                        (1 if bool(args["enabled"]) else 0)
                        if "enabled" in args and args["enabled"] is not None
                        else int(row["enabled"])
                    )
                    conn.execute(
                        """
                        UPDATE schedules
                        SET name = ?, days_mask = ?, start_local = ?, end_local = ?, tz = ?, enabled = ?
                        WHERE id = ?
                        """,
                        (sname, days_mask, start_local, end_local, tz_name, enabled, sid),
                    )
                    log_audit(conn, actor, "schedule_update", f"{sname} (enabled={bool(enabled)})")
                _reconcile_sync()
                return _tool_ok({"ok": True, "id": sid, "name": sname, "enabled": bool(enabled)})

            if name == "delete_schedule":
                sid = args.get("schedule_id")
                if isinstance(sid, bool) or not isinstance(sid, int):
                    return _tool_err("schedule_id must be an integer.")
                with db.connect() as conn:
                    row = conn.execute("SELECT name FROM schedules WHERE id = ?", (sid,)).fetchone()
                    if not row:
                        return _tool_err(f"Schedule #{sid} not found.")
                    conn.execute("DELETE FROM schedules WHERE id = ?", (sid,))
                    log_audit(conn, actor, "schedule_delete", str(row["name"]))
                _reconcile_sync()
                return _tool_ok({"ok": True, "deleted_schedule": str(row["name"]), "id": sid})

            if name == "trigger_discovery":
                count, source = reconciler.discover_once()
                _reconcile_sync()
                return _tool_ok({"ok": True, "discovered": count, "source": source})

            if name == "panic_release_all":
                disable_schedules = bool(args.get("disable_schedules", False))
                with db.connect() as conn:
                    cur = conn.execute("DELETE FROM rules WHERE source = 'manual' AND action = 'block'")
                    cleared_rules = cur.rowcount
                    disabled_scheds = 0
                    if disable_schedules:
                        scur = conn.execute("UPDATE schedules SET enabled = 0 WHERE enabled = 1")
                        disabled_scheds = scur.rowcount
                    log_audit(
                        conn,
                        actor,
                        "release_all",
                        f"cleared_rules={cleared_rules} disabled_schedules={disabled_scheds}",
                    )
                enforcer.release_all()
                _reconcile_sync()
                return _tool_ok(
                    {
                        "ok": True,
                        "cleared_rules": cleared_rules,
                        "disabled_schedules": disabled_scheds,
                    }
                )

            return _tool_err(f"Unknown tool: {name}")
        except (LookupError, ValueError) as exc:
            return _tool_err(str(exc))

    def _www_authenticate(error: str | None = None, scope: str | None = None) -> str:
        parts = ['Bearer realm="shm"']
        if error:
            parts.append(f'error="{error}"')
        if oauth_server is not None:
            parts.append(f'resource_metadata="{oauth_server.issuer}/.well-known/oauth-protected-resource"')
        if scope:
            parts.append(f'scope="{scope}"')
        elif oauth_server is not None:
            parts.append(f'scope="{SCOPE_READ} {SCOPE_WRITE}"')
        return ", ".join(parts)

    @router.get("/mcp")
    async def mcp_get() -> Response:
        return Response(status_code=405, headers={"Allow": "POST", "Cache-Control": "no-store"})

    @router.delete("/mcp")
    async def mcp_delete() -> Response:
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    @router.post("/mcp")
    async def mcp_post(request: Request) -> Response:
        ip = get_client_ip(request)
        if attempts.is_blocked(ip):
            return JSONResponse(
                {"error": "Too many failed authentication attempts. Try again later."},
                status_code=429,
                headers={
                    "Retry-After": str(attempts.retry_after(ip)),
                    "Cache-Control": "no-store",
                },
            )

        presented = parse_authorization_header(request.headers.get("authorization"))
        principal = authenticate_mcp_token(presented, static_token_hash, oauth_server)
        if principal is None:
            if presented and not looks_like_jwt(presented):
                attempts.record_failure(ip)
            return JSONResponse(
                {"error": "Authorization required."},
                status_code=401,
                headers={
                    "WWW-Authenticate": _www_authenticate(),
                    "Cache-Control": "no-store",
                },
            )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                _rpc_error(None, JSONRPC_PARSE_ERROR, "Parse error"),
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        if not isinstance(body, dict):
            return JSONResponse(
                _rpc_error(None, JSONRPC_PARSE_ERROR, "Parse error"),
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        method = body.get("method")
        version = request.headers.get("mcp-protocol-version")
        if method != "initialize" and version and version not in SUPPORTED_VERSIONS:
            return JSONResponse(
                {"error": f"Unsupported MCP protocol version: {version}"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        # Notification (no id): acknowledge with 202
        if "id" not in body:
            return Response(status_code=202, headers={"Cache-Control": "no-store"})

        req_id = body.get("id")
        if body.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return JSONResponse(
                _rpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid Request"),
                headers={"Cache-Control": "no-store"},
            )

        params = body.get("params") if isinstance(body.get("params"), dict) else {}

        try:
            if method == "initialize":
                asked = params.get("protocolVersion")
                negotiated = asked if isinstance(asked, str) and asked in SUPPORTED_VERSIONS else PROTOCOL_VERSION
                return JSONResponse(
                    _rpc_result(
                        req_id,
                        {
                            "protocolVersion": negotiated,
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {
                                "name": "smart-home-manager",
                                "title": "Smart Home Manager",
                                "version": "1.0.0",
                            },
                            "instructions": (
                                "Controls home Wi-Fi/LAN device and group pauses via ARP blackholing. "
                                "Call list_groups or list_devices first to verify exact names/IDs before pausing. "
                                "For one-off future pauses (e.g. 'turn off wifi for the kids at 8pm'), use "
                                "pause_group or pause_device with starts_at='20:00' (and optional ends_at or "
                                "duration_minutes) — do NOT call create_schedule unless the user wants a recurring schedule. "
                                "Protected devices (gateway, host PC, admin devices) can never be paused or deleted. "
                                "Precedence: protected always allowed > device rule/schedule > group rule/schedule "
                                "(block wins across multiple groups)."
                            ),
                        },
                    ),
                    headers={"Cache-Control": "no-store"},
                )

            if method == "ping":
                return JSONResponse(_rpc_result(req_id, {}), headers={"Cache-Control": "no-store"})

            if method == "tools/list":
                allowed_tools = [t for t in TOOLS if scope_for_tool(t["name"]) in principal.scopes]
                return JSONResponse(
                    _rpc_result(req_id, {"tools": allowed_tools}),
                    headers={"Cache-Control": "no-store"},
                )

            if method == "tools/call":
                tool_name = params.get("name")
                if not isinstance(tool_name, str) or not tool_name:
                    return JSONResponse(
                        _rpc_error(req_id, JSONRPC_INVALID_PARAMS, "Missing tool name"),
                        headers={"Cache-Control": "no-store"},
                    )
                if tool_name not in TOOL_NAMES:
                    return JSONResponse(
                        _rpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Unknown tool: {tool_name}"),
                        headers={"Cache-Control": "no-store"},
                    )
                needed = scope_for_tool(tool_name)
                if needed not in principal.scopes:
                    logger.warning(
                        "MCP insufficient scope actor=%s tool=%s needed=%s",
                        principal.actor,
                        tool_name,
                        needed,
                    )
                    return JSONResponse(
                        _rpc_error(
                            req_id,
                            JSONRPC_INVALID_REQUEST,
                            f"{tool_name} requires the {needed} scope, which this token does not have.",
                        ),
                        status_code=403,
                        headers={
                            "WWW-Authenticate": _www_authenticate(
                                error="insufficient_scope", scope=needed
                            ),
                            "Cache-Control": "no-store",
                        },
                    )
                tool_args = params.get("arguments")
                if tool_args is None:
                    tool_args = {}
                if not isinstance(tool_args, dict):
                    return JSONResponse(
                        _rpc_error(req_id, JSONRPC_INVALID_PARAMS, "Tool arguments must be an object"),
                        headers={"Cache-Control": "no-store"},
                    )
                result = _call_tool(principal, tool_name, tool_args)
                logger.info(
                    "MCP tool call actor=%s tool=%s isError=%s",
                    principal.actor,
                    tool_name,
                    result.get("isError"),
                )
                return JSONResponse(
                    _rpc_result(req_id, result),
                    headers={"Cache-Control": "no-store"},
                )

            return JSONResponse(
                _rpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}"),
                headers={"Cache-Control": "no-store"},
            )
        except Exception:
            logger.exception("Unhandled error in MCP method=%s", method)
            return JSONResponse(
                _rpc_error(req_id, JSONRPC_INTERNAL_ERROR, "Internal error"),
                headers={"Cache-Control": "no-store"},
            )

    return router
