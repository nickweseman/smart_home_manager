# Data Model & Precedence Rules

## Core Design Principle
Groups exist **only** in this application's SQLite database. The network enforcer never knows about
groups—it receives a flat list of currently blocked `(mac, ip)` targets computed by `app/resolver.py`.

## SQLite Tables

### `devices`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | INTEGER PK | Auto-increment |
| `mac` | TEXT UNIQUE | Normalized lowercase `aa:bb:cc:dd:ee:ff` |
| `name` | TEXT | User-editable friendly label |
| `hostname` | TEXT | Last hostname reported by BGW320 `devices.ha` |
| `vendor` | TEXT | Offline IEEE OUI manufacturer lookup (or `Private MAC` for randomized MACs) |
| `last_ip` | TEXT | Last known LAN IPv4 address |
| `connection_type` | TEXT | e.g., `Wi-Fi 5GHz`, `Ethernet` |
| `active` | INTEGER | `1` if active on last discovery, else `0` |
| `last_seen` | TEXT | ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) |
| `protected` | INTEGER | `1` = never block (auto-set for gateway & host PC; set manually for admin phone) |
| `favorite` | INTEGER | `1` = pin device on the Groups tab for quick individual pause/allow overrides |

### `groups` & `device_groups`
- `groups(id, name UNIQUE, is_system)`: Many-to-many collections. A device can belong to **0, 1, or N** groups.
- Built-in system group **`Everyone`** (`is_system = 1`) implicitly covers every non-protected device
  without requiring rows in `device_groups`.
- `device_groups(device_id, group_id)` has `ON DELETE CASCADE` on both keys.

### `schedules`
`schedules(id, name, target_type, target_id, days_mask, start_local, end_local, tz, enabled, created_at)`
- `target_type`: `'device'` or `'group'`
- `days_mask`: 7-bit bitmask matching Python `datetime.weekday()` (`Mon=1, Tue=2, Wed=4, Thu=8, Fri=16, Sat=32, Sun=64`; `127` = every day, `31` = Mon–Fri, `96` = Sat–Sun).
- `start_local`, `end_local`: 24-hour `'HH:MM'` in IANA timezone `tz` (default `'America/Chicago'`).
- **Overnight wrap-around:** If `start_local > end_local` (e.g., `21:00` → `07:00`), the schedule is active
  when `(now_local >= start_local and today in days_mask)` OR `(now_local < end_local and yesterday in days_mask)`.
  Evaluating in local IANA timezone ensures DST changes never shift bedtime.

### `rules`
`rules(id, target_type, target_id, action, source, schedule_id, starts_at, ends_at, created_at)`
- `target_type`: `'device'` or `'group'`
- `action`: `'block'` or `'allow'`
- `source`: `'manual'` or `'schedule'`
- Timed pauses/overrides are simply manual rules with a non-null `ends_at` (UTC ISO-8601). No in-memory timers exist;
  the reconciler re-evaluates rules every 15 seconds (and immediately on any write), so reboots and expiry handle themselves.

### `enforcement_state` & `audit_log`
- `enforcement_state(device_id PK, blocked, reason, ip_applied, since, updated_at)`: Last state synced to the enforcer.
- `audit_log(id, ts, actor, action, detail)`: Append-only log of toggles, panic releases, and group/schedule edits.

## Precedence Rules (`resolve_all_devices`)
Evaluated independently for each device at `now_utc`:

1. **Protected wins always:** If `device.protected == 1`, result is `blocked = False` (`protected`).
2. **Device beats group:** Look for active manual rules on the device (newest `created_at`, tie-break highest `id`),
   else any active schedule targeting the device. If either applies, that decides immediately:
   - Device `manual allow` keeps one laptop online while its group is paused.
   - Device `manual block` kills one device in a group without removing it from the group.
3. **Within each group, manual beats schedule:** For each group the device belongs to (plus built-in `Everyone`),
   an active manual rule on that group (newest wins) overrides any active schedule on that group.
   - Example: "Unpause Kids until 9:30" is a group `manual allow` with `ends_at = 21:30` overriding the Kids bedtime schedule.
4. **Across groups, block wins:** If no device-level rule/schedule matched, the device is **blocked** if *any*
   of its groups resolves to `block`. (Unpausing "Living Room" will not unpause an iPad still blocked by "Kids".)
5. **Default:** Allowed.

## REST API & iOS Shortcuts Endpoints
All `/api/*` responses include `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` so iOS Safari/Edge never serve stale state.

- `GET /api/state` — Full snapshot (devices with effective state, `vendor`, `favorite`, + group IDs; groups with effective state + member IDs; schedules; enforcer status; recent audit log).
- `POST /api/devices` / `PATCH /api/devices/{id}` / `DELETE /api/devices/{id}` — Add, edit (`name`, `protected`, `favorite`, `group_ids`), or remove non-protected devices.
- `PUT /api/favorites` — Bulk-update favorite devices pinned on the Groups tab (`{"device_ids": [...]}`).
- `POST /api/devices/{id}/rule` — Body `{"action": "block"|"allow", "duration_minutes": 60 | null}` (or `DELETE /api/devices/{id}/rules` to clear manual overrides).
- `POST /api/groups/{id}/rule` — Body `{"action": "block"|"allow", "duration_minutes": 60 | null}` (or `DELETE /api/groups/{id}/rules` to clear manual overrides).
- `POST /api/shortcuts/group/{group_name}/{action}?minutes=30` — Name-based endpoint tailored for one-tap iOS Shortcuts / Siri (`action` = `block`, `allow`, or `clear`).
- `POST /api/shortcuts/device/{device_name}/{action}?minutes=30` — Name-based shortcut endpoint for a single device.
- `POST /api/panic/release-all` — Clears all active manual block rules (and disables active schedule blocks if `disable_schedules=true`) and immediately calls `enforcer.release_all()`.
