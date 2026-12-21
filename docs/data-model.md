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

- `GET /api/state` — Full snapshot (devices with effective state, `enforcement` status (see below), `vendor`, `favorite`, + group IDs; groups with effective state + member IDs; schedules; enforcer status; recent audit log).
- `POST /api/devices` / `PATCH /api/devices/{id}` / `DELETE /api/devices/{id}` — Add, edit (`name`, `protected`, `favorite`, `group_ids`), or remove non-protected devices.
- `PUT /api/favorites` — Bulk-update favorite devices pinned on the Groups tab (`{"device_ids": [...]}`).
- `POST /api/devices/{id}/rule` — Body `{"action": "block"|"allow", "duration_minutes": 60 | null, "starts_at": "20:00" | "<iso>" | null, "ends_at": "07:00" | "<iso>" | null}` for immediate or one-off future rules without creating a recurring schedule (or `DELETE /api/devices/{id}/rules?pending_only=true` to cancel only a pending one-off rule).
- `POST /api/groups/{id}/rule` — Same body for immediate or one-off future group rules (`DELETE /api/groups/{id}/rules?pending_only=true` to cancel pending). `GET /api/state` exposes `pending_rule` on groups and devices.
- `POST /api/shortcuts/group/{group_name}/{action}?minutes=30` — Name-based endpoint tailored for one-tap iOS Shortcuts / Siri (`action` = `block`, `allow`, or `clear`).
- `POST /api/shortcuts/device/{device_name}/{action}?minutes=30` — Name-based shortcut endpoint for a single device.
- `POST /api/panic/release-all` — Clears all active manual block rules (and disables active schedule blocks if `disable_schedules=true`) and immediately calls `enforcer.release_all()`.

## Input Validation & Safety Invariants
Enforced by the API (`app/main.py`) and re-checked in depth by the reconciler and enforcer.
`tests/test_adversarial.py` covers each one.

- **MAC (`POST /api/devices`):** Must normalize to six hex octets (`aa:bb:cc:dd:ee:ff`; `-` separators and
  upper case accepted). Broadcast, multicast (I/G bit set, e.g. `ff:ff:...`, `01:00:5e:...`, `33:33:...`) and
  `00:00:00:00:00:00` are rejected with `400` (`is_valid_unicast_mac` in `app/config.py`). `ArpEnforcer`
  refuses them too, because a spoofed ARP reply to a broadcast MAC would poison every host on the LAN.
- **IP (`last_ip`):** Blank or a valid dotted IPv4 address, otherwise `400`.
- **Names:** Group and schedule names must not be blank after trimming (`400`). Group names are unique
  case-insensitively, including against the built-in `Everyone` (`409`).
- **Group membership:** Unknown device IDs in `POST`/`PATCH /api/groups` are silently ignored (no `500`).
  System-group IDs in `PATCH /api/devices` `group_ids` are ignored.
- **Schedules:** `start_local`/`end_local` must be ASCII 24-hour `HH:MM` (`00:00`–`23:59`). `tz` must be a
  real IANA zone; blank, path-like, or unknown values return `400`. `days_mask` is `1..127`.
- **Rule durations:** `1` minute to `30` days (`422` otherwise), same for shortcut `?minutes=`.
- **Auth:** When `SHM_API_TOKEN` is set, every `/api/*` route except `/api/health` needs
  `Authorization: Bearer <token>` or `?token=<token>` (constant-time compare).

### Stale IP / DHCP reuse
ARP blocking blackholes an **IP** at the gateway, so a blocked device's stale `last_ip` must never be
enforced once another device holds that IP:
1. **Discovery** clears `last_ip` from any other record when an *active* device reports that IP.
2. **Reconciler** (`Reconciler._owns_ip`): if several devices share an IP, it only sends a target for the
   sole *active* claimant. Otherwise it skips the target and logs a warning. The device still resolves as
   `blocked` in `/api/state` but is not sent to the enforcer.
3. **`ArpEnforcer.sync`** drops any IP claimed by more than one MAC.
4. **Liveness probes** count a target as alive only if the ARP reply's MAC matches (never on IP alone).
5. **Discovery ignores `BLACKHOLE_MAC`.** While a block works, the BGW320 lists the paused IP under
   `02:53:48:4d:00:01`. That record is never stored as a device (it would claim the IP and cancel the
   pause); it is only used as router confirmation (`get_gateway_blackholed_ips`).
6. **Blocked device moves IP.** When the ARP sniffer sees a blocked MAC sending ARP from a new IP, the
   enforcer follows it immediately (`_ip_overrides`) and the reconciler writes the new `last_ip`
   (clearing it from other records, audit `ip_change`). Rejected: `0.0.0.0` (DHCP DAD probes), the
   gateway/host IPs, broadcast/link-local, anything outside the gateway's /24, and IPs another blocked
   target holds.

### Enforcement status (`devices[].enforcement` in `GET /api/state`)
`null` unless the device is paused. Otherwise `{code, ip}` from `Reconciler.enforcement_status()`:
| code | meaning |
|---|---|
| `confirmed` | Block packets are being sent **and** the router's `devices.ha` shows the IP under `BLACKHOLE_MAC` (last read < 180 s). The BGW320 lists that MAC under only one IP at a time, so at most one paused device is `confirmed`; the rest show `blocking`. |
| `blocking` | Device is online and block packets are being sent. |
| `waiting` | Sent to the enforcer but the device is not answering on that IP (offline, or moved). UI flags it red only when the device looks online. |
| `no_ip` | No `last_ip`, so nothing can be blocked. |
| `ip_conflict` | Another active record claims the same IP; skipped for safety. |
| `dry_run` | Noop enforcer. |
| `pending` | Not (yet) accepted by the enforcer (next reconcile pass, or refused by an enforcer guard). |

## MCP Endpoint & Dual Auth (`POST /mcp`)
Streamable HTTP JSON-RPC 2.0 endpoint supporting protocol versions `2025-11-25`, `2025-06-18`,
`2025-03-26`, and `2024-11-05` (`GET /mcp` → `405 Allow: POST`, `DELETE /mcp` → `204`).

- **Dual auth (on `/mcp`):**
  1. **Static bearer token:** `scrypt` hash stored in git-ignored `data/mcp_token_hash.txt` (or `SHM_MCP_TOKEN_HASH`); grants full `wifi:read` + `wifi:write`. Minted via `.\.venv\Scripts\python.exe -m app.mcp_cli mint-token` (copies plaintext to Windows clipboard via `clip.exe`, never printed).
  2. **OAuth 2.1 (`app/mcp_oauth.py`):** RFC 9728 (`/.well-known/oauth-protected-resource`, `.../mcp`), RFC 8414 (`/.well-known/oauth-authorization-server`), rate-limited/capped RFC 7591 DCR (`POST /oauth/register`) + optional static client fallback, PKCE `S256`-required `/oauth/authorize` (gated externally by whole-host Cloudflare Access PIN + CSRF-protected consent form), audience-bound HS256 JWT access tokens (`aud = https://<custom domain>/mcp`), and rotating SHA-256-hashed refresh tokens (`data/oauth_store.json`) with family-wide reuse revocation.
- **Scopes (server-side enforced, fail-closed):**
  - `wifi:read`: `get_status`, `list_devices`, `list_groups`, `list_schedules`, `get_audit_log`.
  - `wifi:write`: every other tool (`pause_group`, `unpause_group`, `clear_group_override`, `pause_device`, `unpause_device`, `clear_device_override`, `create_group`, `update_group`, `delete_group`, `update_device`, `delete_device`, `create_schedule`, `update_schedule`, `delete_schedule`, `trigger_discovery`, `panic_release_all`).
- **Safety invariants:** `protected` is immutable via MCP; protected devices can never be paused or deleted; system group `Everyone` cannot be edited or deleted; all MCP writes log `actor = "mcp:<client>"` in `audit_log` and reconcile immediately.
