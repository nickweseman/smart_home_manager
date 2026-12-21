from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.db import parse_utc_iso

_HHMM_RE = re.compile(r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$", re.ASCII)
MAX_MANUAL_RULE_DAYS = 30


@dataclass(frozen=True)
class DeviceRecord:
    id: int
    mac: str
    name: str
    last_ip: str
    protected: bool
    group_ids: tuple[int, ...]


@dataclass(frozen=True)
class GroupRecord:
    id: int
    name: str
    is_system: bool


@dataclass(frozen=True)
class RuleRecord:
    id: int
    target_type: str  # 'device' | 'group'
    target_id: int
    action: str  # 'block' | 'allow'
    source: str  # 'manual' | 'schedule'
    starts_at: datetime
    ends_at: datetime | None
    created_at: datetime


@dataclass(frozen=True)
class ScheduleRecord:
    id: int
    name: str
    target_type: str  # 'device' | 'group'
    target_id: int
    days_mask: int  # bit 0 = Mon .. bit 6 = Sun
    start_local: str  # 'HH:MM'
    end_local: str  # 'HH:MM'
    tz: str
    enabled: bool


@dataclass(frozen=True)
class ResolvedState:
    device_id: int
    blocked: bool
    reason: str
    # 'protected' | 'device_manual' | 'device_schedule' | 'group_manual' | 'group_schedule' | 'default'
    source: str
    ends_at: datetime | None = None


@dataclass(frozen=True)
class GroupResolvedState:
    group_id: int
    action: str  # 'block' | 'allow' | 'none'
    reason: str
    source: str  # 'group_manual' | 'group_schedule' | 'default'
    ends_at: datetime | None = None


def _parse_hhmm(value: str) -> time:
    hh_str, mm_str = value.strip().split(":", 1)
    return time(hour=int(hh_str), minute=int(mm_str))


def _parse_rule_time(value: str, tz: ZoneInfo, anchor_local: datetime) -> datetime:
    """Parse either 24-hour local HH:MM (next occurrence after anchor_local) or ISO-8601."""
    cleaned = value.strip()
    if _HHMM_RE.match(cleaned):
        t = _parse_hhmm(cleaned)
        cand = datetime.combine(anchor_local.date(), t, tzinfo=tz)
        if cand <= anchor_local:
            cand = datetime.combine(anchor_local.date() + timedelta(days=1), t, tzinfo=tz)
        return cand.astimezone(timezone.utc)

    iso_str = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(iso_str)
    except ValueError as exc:
        raise ValueError(
            f"Invalid time {value!r}; use 24-hour HH:MM (e.g. '20:00') or ISO-8601 timestamp."
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt.astimezone(timezone.utc)


def resolve_manual_rule_window(
    *,
    starts_at: str | None,
    ends_at: str | None,
    duration_minutes: int | None,
    tz_name: str,
    now_utc: datetime,
) -> tuple[datetime, datetime | None, bool]:
    """Compute (starts_at_utc, ends_at_utc, is_future) for an immediate or one-off scheduled rule."""
    if ends_at and duration_minutes is not None:
        raise ValueError("Specify either duration_minutes or ends_at, not both.")
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise ValueError(f"Unknown timezone: {tz_name!r}") from exc

    now_local = now_utc.astimezone(tz)
    if starts_at and starts_at.strip():
        start_utc = _parse_rule_time(starts_at, tz, now_local)
        if start_utc < now_utc - timedelta(minutes=1):
            raise ValueError("starts_at must be in the future (or omit to start immediately).")
        if start_utc > now_utc + timedelta(days=MAX_MANUAL_RULE_DAYS):
            raise ValueError(f"starts_at cannot be more than {MAX_MANUAL_RULE_DAYS} days in the future.")
    else:
        start_utc = now_utc

    is_future = start_utc > now_utc

    if duration_minutes is not None:
        if isinstance(duration_minutes, bool) or not isinstance(duration_minutes, int):
            raise ValueError("duration_minutes must be an integer.")
        if duration_minutes < 1 or duration_minutes > 60 * 24 * MAX_MANUAL_RULE_DAYS:
            raise ValueError(f"duration_minutes must be between 1 and {60 * 24 * MAX_MANUAL_RULE_DAYS}.")
        end_utc: datetime | None = start_utc + timedelta(minutes=duration_minutes)
    elif ends_at and ends_at.strip():
        end_utc = _parse_rule_time(ends_at, tz, start_utc.astimezone(tz))
        if end_utc <= start_utc:
            raise ValueError("ends_at must be after starts_at.")
        if end_utc > start_utc + timedelta(days=MAX_MANUAL_RULE_DAYS):
            raise ValueError(f"ends_at cannot be more than {MAX_MANUAL_RULE_DAYS} days after starts_at.")
    else:
        end_utc = None

    return start_utc, end_utc, is_future


def pick_pending_rule(
    rules: list[RuleRecord],
    target_type: str,
    target_id: int,
    now_utc: datetime,
) -> RuleRecord | None:
    """Return the next upcoming future manual rule for a target, if any."""
    upcoming = [
        r
        for r in rules
        if r.source == "manual"
        and r.target_type == target_type
        and r.target_id == target_id
        and r.starts_at > now_utc
        and (r.ends_at is None or r.ends_at > r.starts_at)
    ]
    if not upcoming:
        return None
    return min(upcoming, key=lambda r: (r.starts_at, -r.id))


def is_schedule_active(schedule: ScheduleRecord, now_utc: datetime) -> bool:
    """Return True if a recurring local-time schedule is active at `now_utc`.

    Evaluates in the schedule's IANA timezone so DST transitions never shift
    bedtime, and handles overnight wrap-around windows (e.g. 21:00 -> 07:00).
    """
    if not schedule.enabled or schedule.days_mask <= 0:
        return False

    tz = ZoneInfo(schedule.tz)
    now_local = now_utc.astimezone(tz)
    start_t = _parse_hhmm(schedule.start_local)
    end_t = _parse_hhmm(schedule.end_local)
    cur_t = now_local.time().replace(second=0, microsecond=0)

    today_bit = 1 << now_local.weekday()
    yesterday_bit = 1 << ((now_local - timedelta(days=1)).weekday())

    if start_t == end_t:
        return bool(schedule.days_mask & today_bit)

    if start_t < end_t:
        return bool(schedule.days_mask & today_bit) and (start_t <= cur_t < end_t)

    # Overnight wrap-around: e.g. 21:00 -> 07:00
    in_evening = bool(schedule.days_mask & today_bit) and (cur_t >= start_t)
    in_morning = bool(schedule.days_mask & yesterday_bit) and (cur_t < end_t)
    return in_evening or in_morning


def schedule_active_ends_at_utc(schedule: ScheduleRecord, now_utc: datetime) -> datetime | None:
    """If `schedule` is currently active, return the UTC end time of the current window."""
    if not is_schedule_active(schedule, now_utc):
        return None
    tz = ZoneInfo(schedule.tz)
    now_local = now_utc.astimezone(tz)
    start_t = _parse_hhmm(schedule.start_local)
    end_t = _parse_hhmm(schedule.end_local)
    cur_t = now_local.time().replace(second=0, microsecond=0)

    end_date = now_local.date()
    if start_t > end_t and cur_t >= start_t:
        end_date = end_date + timedelta(days=1)
    elif start_t == end_t:
        end_date = end_date + timedelta(days=1)

    end_local = datetime.combine(end_date, end_t, tzinfo=tz)
    return end_local.astimezone(timezone.utc)


def is_rule_active(rule: RuleRecord, now_utc: datetime) -> bool:
    if rule.starts_at > now_utc:
        return False
    if rule.ends_at is not None and now_utc >= rule.ends_at:
        return False
    return True


def _pick_newest_rule(rules: list[RuleRecord]) -> RuleRecord | None:
    if not rules:
        return None
    return max(rules, key=lambda r: (r.created_at, r.id))


def _resolve_single_group(
    group: GroupRecord,
    group_manual_rules: list[RuleRecord],
    group_schedules: list[ScheduleRecord],
    now_utc: datetime,
) -> GroupResolvedState:
    newest = _pick_newest_rule(group_manual_rules)
    if newest is not None:
        if newest.action == "block":
            return GroupResolvedState(
                group_id=group.id,
                action="block",
                reason=f"Group '{group.name}' paused",
                source="group_manual",
                ends_at=newest.ends_at,
            )
        return GroupResolvedState(
            group_id=group.id,
            action="allow",
            reason=f"Group '{group.name}' allowed (override)",
            source="group_manual",
            ends_at=newest.ends_at,
        )

    active_scheds = [s for s in group_schedules if is_schedule_active(s, now_utc)]
    if active_scheds:
        # Pick schedule ending latest (or first by id)
        chosen = max(
            active_scheds,
            key=lambda s: (schedule_active_ends_at_utc(s, now_utc) or now_utc, -s.id),
        )
        return GroupResolvedState(
            group_id=group.id,
            action="block",
            reason=f"Schedule '{chosen.name}' ({group.name})",
            source="group_schedule",
            ends_at=schedule_active_ends_at_utc(chosen, now_utc),
        )

    return GroupResolvedState(
        group_id=group.id,
        action="none",
        reason="Active",
        source="default",
        ends_at=None,
    )


def resolve_groups(
    groups: list[GroupRecord],
    rules: list[RuleRecord],
    schedules: list[ScheduleRecord],
    now_utc: datetime,
) -> dict[int, GroupResolvedState]:
    active_group_rules: dict[int, list[RuleRecord]] = {}
    for r in rules:
        if r.target_type == "group" and r.source == "manual" and is_rule_active(r, now_utc):
            active_group_rules.setdefault(r.target_id, []).append(r)

    group_scheds: dict[int, list[ScheduleRecord]] = {}
    for s in schedules:
        if s.target_type == "group":
            group_scheds.setdefault(s.target_id, []).append(s)

    return {
        g.id: _resolve_single_group(
            g,
            active_group_rules.get(g.id, []),
            group_scheds.get(g.id, []),
            now_utc,
        )
        for g in groups
    }


def resolve_all_devices(
    devices: list[DeviceRecord],
    groups: list[GroupRecord],
    rules: list[RuleRecord],
    schedules: list[ScheduleRecord],
    now_utc: datetime,
) -> dict[int, ResolvedState]:
    """Compute effective allow/block state for every device according to docs/data-model.md.

    Precedence:
      1. Protected wins always (never blocked).
      2. Device beats group (device manual > device schedule).
      3. Within each group, manual beats schedule.
      4. Across groups (including built-in system group 'Everyone'), block wins.
      5. Default: allowed.
    """
    active_dev_rules: dict[int, list[RuleRecord]] = {}
    for r in rules:
        if r.target_type == "device" and r.source == "manual" and is_rule_active(r, now_utc):
            active_dev_rules.setdefault(r.target_id, []).append(r)

    dev_scheds: dict[int, list[ScheduleRecord]] = {}
    for s in schedules:
        if s.target_type == "device":
            dev_scheds.setdefault(s.target_id, []).append(s)

    group_states = resolve_groups(groups, rules, schedules, now_utc)
    system_group_ids = [g.id for g in groups if g.is_system]

    results: dict[int, ResolvedState] = {}

    for dev in devices:
        # 1. Protected wins always
        if dev.protected:
            results[dev.id] = ResolvedState(
                device_id=dev.id,
                blocked=False,
                reason="Protected device",
                source="protected",
                ends_at=None,
            )
            continue

        # 2. Device beats group: device manual > device schedule
        dev_manual = _pick_newest_rule(active_dev_rules.get(dev.id, []))
        if dev_manual is not None:
            if dev_manual.action == "block":
                results[dev.id] = ResolvedState(
                    device_id=dev.id,
                    blocked=True,
                    reason="Paused individually",
                    source="device_manual",
                    ends_at=dev_manual.ends_at,
                )
            else:
                results[dev.id] = ResolvedState(
                    device_id=dev.id,
                    blocked=False,
                    reason="Allowed (device override)",
                    source="device_manual",
                    ends_at=dev_manual.ends_at,
                )
            continue

        active_dev_scheds = [
            s for s in dev_scheds.get(dev.id, []) if is_schedule_active(s, now_utc)
        ]
        if active_dev_scheds:
            chosen = max(
                active_dev_scheds,
                key=lambda s: (schedule_active_ends_at_utc(s, now_utc) or now_utc, -s.id),
            )
            results[dev.id] = ResolvedState(
                device_id=dev.id,
                blocked=True,
                reason=f"Schedule '{chosen.name}'",
                source="device_schedule",
                ends_at=schedule_active_ends_at_utc(chosen, now_utc),
            )
            continue

        # 3 & 4. Group evaluation: manual beats schedule per group; block wins across groups
        effective_gids = list(dict.fromkeys([*dev.group_ids, *system_group_ids]))
        blocking_groups: list[GroupResolvedState] = []
        allowing_groups: list[GroupResolvedState] = []

        for gid in effective_gids:
            gstate = group_states.get(gid)
            if not gstate:
                continue
            if gstate.action == "block":
                blocking_groups.append(gstate)
            elif gstate.action == "allow":
                allowing_groups.append(gstate)

        if blocking_groups:
            # Prefer manual block reason, then indefinite (None) ends_at, then latest ends_at
            def _block_rank(gs: GroupResolvedState):
                is_manual = 1 if gs.source == "group_manual" else 0
                is_indefinite = 1 if gs.ends_at is None else 0
                end_ts = gs.ends_at.timestamp() if gs.ends_at else float("inf")
                return (is_manual, is_indefinite, end_ts)

            winner = max(blocking_groups, key=_block_rank)
            reason = winner.reason
            if len(blocking_groups) > 1:
                reason = f"{winner.reason} (+{len(blocking_groups) - 1} more)"
            results[dev.id] = ResolvedState(
                device_id=dev.id,
                blocked=True,
                reason=reason,
                source=winner.source,
                ends_at=winner.ends_at,
            )
            continue

        if allowing_groups:
            winner = allowing_groups[0]
            results[dev.id] = ResolvedState(
                device_id=dev.id,
                blocked=False,
                reason=winner.reason,
                source=winner.source,
                ends_at=winner.ends_at,
            )
            continue

        # 5. Default: allowed
        results[dev.id] = ResolvedState(
            device_id=dev.id,
            blocked=False,
            reason="Allowed",
            source="default",
            ends_at=None,
        )

    return results


def load_snapshot_from_db(
    conn: sqlite3.Connection,
) -> tuple[list[DeviceRecord], list[GroupRecord], list[RuleRecord], list[ScheduleRecord]]:
    """Load devices, groups, rules, and schedules from SQLite into pure resolver records."""
    dg_rows = conn.execute("SELECT device_id, group_id FROM device_groups").fetchall()
    dev_to_groups: dict[int, list[int]] = {}
    for row in dg_rows:
        dev_to_groups.setdefault(int(row["device_id"]), []).append(int(row["group_id"]))

    devices = [
        DeviceRecord(
            id=int(row["id"]),
            mac=str(row["mac"]),
            name=str(row["name"] or row["hostname"] or row["mac"]),
            last_ip=str(row["last_ip"] or ""),
            protected=bool(row["protected"]),
            group_ids=tuple(sorted(dev_to_groups.get(int(row["id"]), []))),
        )
        for row in conn.execute("SELECT * FROM devices ORDER BY id").fetchall()
    ]

    groups = [
        GroupRecord(
            id=int(row["id"]),
            name=str(row["name"]),
            is_system=bool(row["is_system"]),
        )
        for row in conn.execute("SELECT * FROM groups ORDER BY is_system DESC, name COLLATE NOCASE").fetchall()
    ]

    rules: list[RuleRecord] = []
    for row in conn.execute("SELECT * FROM rules ORDER BY id").fetchall():
        starts_at = parse_utc_iso(row["starts_at"])
        created_at = parse_utc_iso(row["created_at"])
        if starts_at is None or created_at is None:
            continue
        rules.append(
            RuleRecord(
                id=int(row["id"]),
                target_type=str(row["target_type"]),
                target_id=int(row["target_id"]),
                action=str(row["action"]),
                source=str(row["source"]),
                starts_at=starts_at,
                ends_at=parse_utc_iso(row["ends_at"]),
                created_at=created_at,
            )
        )

    schedules = [
        ScheduleRecord(
            id=int(row["id"]),
            name=str(row["name"]),
            target_type=str(row["target_type"]),
            target_id=int(row["target_id"]),
            days_mask=int(row["days_mask"]),
            start_local=str(row["start_local"]),
            end_local=str(row["end_local"]),
            tz=str(row["tz"]),
            enabled=bool(row["enabled"]),
        )
        for row in conn.execute("SELECT * FROM schedules ORDER BY id").fetchall()
    ]

    return devices, groups, rules, schedules
