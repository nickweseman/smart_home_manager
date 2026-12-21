# AGENTS.md

Smart Home Manager: a self-hosted, phone-first LAN device & group pause controller (PWA) designed to
replace the AT&T Smart Home Manager iOS app on an AT&T Fiber **BGW320-500** with **$0 additional hardware**.

Single FastAPI + SQLite process running natively on an always-on Windows PC on the home LAN, with a
pluggable `BaseEnforcer` backend (ARP blackholing via Npcap + Scapy, read-only BGW320 `devices.ha`
discovery, Windows Startup scheduled task bound to `127.0.0.1:8000`, Cloudflare Tunnel + Access on
the custom domain, and Tailscale Serve as private break-glass backup). No frontend build step.

The work goes in phases; do one phase at a time and stop for the user's check.

## Status
- **Phase 0 (project scaffold & ARP feasibility verification):** **DONE & VERIFIED.**
  1. IPv6 disabled on BGW320-500 (`http://192.168.1.254/cgi-bin/ip6lan.ha`).
  2. Read-only `scripts/discover_bgw.py` verified against live BGW320 `devices.ha`.
  3. Live `scripts/test_arp_block.py` verified from wired Ethernet PC against a Wi-Fi laptop behind
     the BGW320 + AP-mode mesh: streaming stopped cleanly once buffer drained and recovered nearly
     immediately on `Ctrl+C`.
- **Phase 1 (core webapp, SQLite, reconciler, ARP enforcer, mobile PWA):** **DONE & VERIFIED.**
  - Live group/device pause, Favorite Devices on Groups tab, split searchable Group Members &
    Favorites pickers with member chips, simplified `Unpause` / `Allow…` / `Re-pause (Group)` buttons,
    offline Scapy OUI vendor naming, smart device sorting (`Active / With IP` default), and device
    deletion verified on live LAN with `SHM_ENFORCER=arp`.
- **Phase 2 (remote access & always-on Windows service):** **DONE & VERIFIED.**
  - Rerunnable Windows Task Scheduler startup task (`SmartHomeManager` as `NT AUTHORITY\SYSTEM`,
    no 72h timeout, self-replacing on rerun via Task Scheduler → Run).
  - Tailscale Serve (`tailscale serve --bg 8000`) verified over cellular 5G from iPhone with live
    UI updates and PWA Home Screen icon.
  - Hardened against Windows Npcap ARP loopback self-poisoning, offline unknown-unicast switch
    flooding, PowerShell 5.1 stderr termination, and iOS WebKit `/api/state` caching.
- **Hardening pass (adversarial tests):** **DONE.** `tests/test_adversarial.py` (64 cases) plus fixes for
  unsafe MACs, invalid IPs, stale-IP reuse, FK 500s on unknown group members, blank names, malformed tz,
  and constant-time token compare. See "Input Validation & Safety Invariants" in `docs/data-model.md`.
- **Active LAN ARP sweep (2026-12-12):** **DONE.** Discovery merges BGW320 `devices.ha` with a Scapy
  ARP sweep of the /24 and the OS ARP cache, so wired devices the BGW320 omits or marks off are found.
- **Pause-reliability pass (2026-12-13):** **DONE & VERIFIED LIVE.**
  - Fixed a self-cancelling pause: the BGW320 lists a blocked IP under `BLACKHOLE_MAC`, discovery saved
    that as a device, and it wiped the real device's IP (gotcha #6).
  - Per-device **enforcement status** in `/api/state` and the UI (`Blocking ✓` / `Blocking` /
    `Not blocking yet` / `Waiting` / `Not blocking` / `Dry run` / `Applying…`), plus a red
    "N not actually blocked" warning on paused group cards.
  - The ARP sniffer follows a paused device to a new IP immediately and records it (audit `ip_change`).
  - `SHM_ARP_INTERVAL` default lowered 1.5 s → 0.5 s (gotcha #7).
  - Verified on the live LAN: a streaming box is cut off both on Wi-Fi and wired directly into the BGW320.
- **Phase 3 (custom domain via Cloudflare Tunnel + Access, 2026-12-19):** **DONE & VERIFIED LIVE.**
  - Reused the PC's existing `Cloudflared` Windows service (`LocalSystem`, `Automatic`) with a
    Published application route for the custom domain → `http://127.0.0.1:8000`.
  - Created the Self-hosted Cloudflare Access Application **before** the route (zero unauthenticated
    window), covering the entire custom domain including `/api/health` (no path bypasses). Single
    `Allow` policy for household email with **One-time PIN** IdP explicitly enabled under
    *Integrations → Identity providers* (required so iPhone standalone PWA stays in-app instead of
    bouncing to Cloudflare dashboard login), **1-month** session, webapp only (no Service Token /
    no iOS Shortcuts).
  - Hardened `scripts/install_service.ps1` and `scripts/run_server.ps1` to bind `127.0.0.1:8000`
    by default (loopback-only, closing direct LAN port 8000 access; Task Scheduler `Author = _Nick`).
  - Hardened `app/static/js/app.js` (`redirect: "manual"` + auto-reload on `opaqueredirect` or
    `text/html` when an Access session expires) and bumped `index.html` to `?v=4`.
  - Verified live: unauthenticated `302` on `/`, `/api/health`, `/api/state`; PC browser + iPhone
    standalone PWA OTP sign-in; LAN pause test and cellular 5G (Wi-Fi off, Tailscale VPN off)
    remote pause/unpause enforcement and recovery.
  - Tailscale Serve remains enabled on `127.0.0.1:8000` as a private break-glass backup.
- **Kill-switch pass (2026-12-20):** **DONE & DEPLOYED; live pause test still pending.** Logs showed paused
  tablets dropping out of the block for minutes: one late reply to a 0.5 s broadcast probe marked the
  device offline and stopped poisoning both sides. Now (gotcha #8): probes are batched, unicast +
  broadcast, 1 s timeout, on their own thread; a device goes offline only after 3 missed probes in a row;
  the router side stays poisoned for 5 min after that (and from the first second for devices the router
  lists as connected, `BlockedTarget.recently_active`); newly online devices get a 3 s fast re-poison burst.
  - Service restarted on the new code 2026-12-20 08:06 local; `/api/health` OK, no errors.
  - **Next session: ask the user how the next real pause went.** To check it: pause the kids' group while
    a device is in use and have them start *new* content (buffered video still plays out; offline games
    never need the internet). In the log, look for `ARP target online` within ~1 s of `QUEUED BLOCK`, and
    for `stopped answering — router side stays blocked` lines (a device dropping out). Before this pass,
    a Kindle Fire was re-detected every few minutes during a pause; each re-detection was a leak window.
  - Not built (offer only if the live test still shows leaks): actively cutting a paused device's open
    connections (TCP RST injection from the gateway→blackhole frames the host PC receives). It wouldn't stop
    buffered video and does nothing for QUIC/UDP, so it's a second step at most.
- **MCP endpoint + dual auth + on-demand scheduled downtime (2026-12-21, commits `12159f9`, `32041cb`):** **DONE, DEPLOYED & VERIFIED LIVE (external gates & UI restart confirmed; LLM client connection untested until user connects).**
  - Added Streamable HTTP MCP at `POST /mcp` (`GET /mcp` → `405 Allow: POST`, `DELETE /mcp` → `204`), zero new dependencies, supporting MCP protocol versions `2025-11-25` (Gemini), `2025-06-18`, `2025-03-26`, and `2024-11-05`.
  - **Dual auth:** accepts either a static `scrypt`-hashed bearer token (stored in git-ignored `data/mcp_token_hash.txt` instead of Windows Credential Manager because `SmartHomeManager` runs as `NT AUTHORITY\SYSTEM`; kept separate from `SHM_API_TOKEN` so the browser PWA stays unchanged; minted to Windows clipboard via `.\.venv\Scripts\python.exe -m app.mcp_cli mint-token`) OR an OAuth 2.1 HS256 JWT access token (`app/mcp_oauth.py`: RFC 9728/8414 metadata using git-ignored `data/public_url.txt`, rate-limited/capped RFC 7591 DCR + optional static client fallback, PKCE `S256`-required CSRF-protected `/oauth/authorize`, `aud` = `https://<custom domain>/mcp`, HS256 signing key in `data/oauth_signing_key.txt`, rotating SHA-256-hashed refresh tokens in `data/oauth_store.json` with family-wide reuse revocation).
  - **Full read-write tool surface (21 tools) with fail-closed scopes:** `wifi:read` (`get_status`, `list_devices`, `list_groups`, `list_schedules`, `get_audit_log`) and `wifi:write` (pause/unpause/clear overrides for groups & devices, group/device/schedule CRUD, `trigger_discovery`, `panic_release_all`). `protected` is immutable via MCP (approved 2026-12-21); protected devices can never be paused or deleted; `Everyone` cannot be edited/deleted; writes log `actor = "mcp:<client>"`.
  - **Cloudflare Access (3-app layout on the custom domain):** existing whole-host `Smart Home Manager` (`Nick only` One-time PIN) covers `/`, `/api/*`, and `/oauth/authorize`; added two `AI bypass` apps: `Smart Home Manager MCP` (`/mcp`) and `Smart Home Manager OAuth` (`/.well-known/oauth-*`, `/oauth/token`, `/oauth/register`).
  - **Instant OAuth revocation (static bearer unaffected):** run `.\.venv\Scripts\python.exe -m app.mcp_cli revoke-oauth` (deletes `data/oauth_signing_key.txt` and `data/oauth_store.json`) and restart `SmartHomeManager` in Task Scheduler.
  - **On-demand one-off scheduled downtime (`32041cb`):** `POST /api/groups/{id}/rule`, `POST /api/devices/{id}/rule`, and MCP `pause_group`/`unpause_group`/`pause_device`/`unpause_device` accept optional `starts_at` and `ends_at` (24-hour local `HH:MM` resolving to the next upcoming occurrence in `America/Chicago`, or ISO-8601; overnight `ends_at` wraps to the next day; `duration_minutes` measured from `starts_at`) using `rules.starts_at` without creating a recurring schedule in the Schedules tab. `GET /api/state` and MCP `get_status`/`list_groups`/`list_devices` expose `pending_rule` (`pending_one_off`), `DELETE .../rules?pending_only=true` and `clear_*_override(pending_only=True)` cancel pending rules without disturbing active ones, and the PWA Pause/Allow modal + cards (`index.html?v=6`) include a **Start at** picker at the top (blank custom minutes defaults to "Until turned off" on Apply), pending badge, and **Cancel Scheduled** button.
  - **Verification (2026-12-21):** `143 passed` (`.\.venv\Scripts\pytest.exe`, including 12 tests in `tests/test_mcp.py`); live external checks on the custom domain: `GET /`, `GET /api/health`, `GET /oauth/authorize` → `302` to Access PIN; `GET /.well-known/oauth-protected-resource`, `.../mcp`, `/.well-known/oauth-authorization-server` → `200` JSON; `POST /oauth/token` (empty) → `401`; `POST /oauth/register` (`{}`) → `400`; `POST /mcp` (no auth) → `401` with `WWW-Authenticate` `resource_metadata`; `GET /mcp` → `405`; local `/api/health` → `200` live ARP. Service restarted by Nick after both deploys and confirmed working; Gemini / Claude / Muse live client connection not yet tested.
- **Runtime state outside OneDrive + daily SQLite backup (2026-12-21, commit `f17e95a`):** **DONE & VERIFIED LIVE.**
  - Added optional `SHM_BACKUP_PATH` and `SHM_BACKUP_INTERVAL` (default `86400` s) in `app/config.py`, `Database.backup_to()` in `app/db.py` (SQLite online backup API staged next to live DB and copied into place with `unlink` + `shutil.copyfile` so Windows NTFS inherits the OneDrive destination folder's ACL instead of preserving `C:\ProgramData`'s `SYSTEM`-only ACL from an `os.replace` move), background `_backup_loop()` in `app/reconciler.py`, and `SHM_LOG_DIR` support in `scripts/run_server.ps1`.
  - Migrated live runtime paths in local `.env` to `C:\ProgramData\SmartHomeManager\` (`smart_home_manager.db`, `data\`, `logs\`) with daily clean SQLite snapshots to the user's OneDrive backup folder, eliminating OneDrive sync churn and live-SQLite lock contention.
  - **Verification (2026-12-21):** `147 passed` (`.\.venv\Scripts\pytest.exe`, including 4 new tests in `tests/test_backup.py`); restarted `SmartHomeManager` service verified live (`GET /api/health` → `200` live ARP with `last_backup_at` set, `GET /.well-known/oauth-protected-resource` → `200` from `C:\ProgramData\SmartHomeManager\data`, logs writing to `C:\ProgramData\SmartHomeManager\logs\smart_home_manager.log`, clean 86 KB SQLite snapshot written to OneDrive backup folder, old runtime files removed from the OneDrive repo folder).
- **No phase is in progress.** The next session starts fresh and should ask the user what to do next.
  Candidate follow-ups are listed under "Open follow-ups" below; do not start them unasked.
- **Fallback (not built; only if ARP fails again):** `app/enforcers/bgw_packetfilter.py`
  behind `BaseEnforcer` remains an option without touching the DB schema, resolver, API, or UI.

## Open follow-ups (not started; offer, don't assume)
1. **Per-device block confirmation by sniffing.** `confirmed` relies on the BGW320's `devices.ha`, which
   lists `BLACKHOLE_MAC` under only one IP at a time, so at most one paused device shows `Blocking ✓`.
   Frames addressed to `BLACKHOLE_MAC` are forwarded to the host PC's port, so counting gateway→target
   frames to the blackhole would confirm every paused device independently.
2. **Host PC's own ARP cache gets poisoned for paused IPs.** The `to_gateway` frame (psrc = target IP,
   hwsrc = `BLACKHOLE_MAC`) loops back through Npcap into Windows, so the host PC cannot reach a paused
   device (harmless to blocking; breaks e.g. casting discovery from the PC). Fix like `_pin_gateway_arp`,
   or restore the host entry on unblock.
3. **New / randomized-MAC device alerts.** iOS/Android "Private Wi-Fi Address" (rotating) creates a new
   device record outside its groups, so it escapes a group pause. Options: alert on new devices, or put
   new devices into a quarantine group.
4. **BGW320 packet-filter enforcer** (see Fallback) if ARP ever fails for a device again.

## Known limits of ARP blocking (explain to the user when relevant)
- Only the route to the internet is cut; LAN-local traffic (Plex/NAS, casting, local game streaming) keeps working.
- Devices can leave the LAN: cellular data, hotspots, neighbors' Wi-Fi, or a travel router (which hides
  everything behind its own MAC).
- Each network adapter has its own MAC (e.g. a device's Wi-Fi and Ethernet), and each must be in the group.
- The app fails open: if the host PC sleeps, reboots, or the service stops, every pause is lifted.
- Video apps buffer minutes of content; test a pause by starting **new** content, not by watching
  something already playing.
- If AT&T firmware re-enables IPv6 on the BGW320, IPv6 traffic bypasses ARP blocking entirely.

## Debugging a pause that "doesn't work"
1. Check the device's enforcement badge in the UI (or `devices[].enforcement` in `/api/state`).
2. `smart_home_manager.log` lines, in order: `ARP QUEUED BLOCK` (sent to enforcer) → `ARP target online —
   actively pausing` (probe answered) or `ARP target online (sniffed)` (sniffer saw it) → packets flowing.
   `QUEUED` with no `online` line means the device never answered on that IP. `Refusing to ARP-block` /
   `Not enforcing block` mean a safety guard skipped it. `changed IP` means the sniffer followed a move.
3. Live wire check (Admin shell, `.venv` Python + Scapy `sniff`): IP frames addressed to `BLACKHOLE_MAC`
   for the target's IP show which side is poisoned (gateway→target and target→gateway). If a device still
   works while few of its frames go to the blackhole, its real traffic is flowing on real MACs.
4. Don't trust BGW320 "on/off" or connection labels as ground truth: they lag and misreport wired devices.

## Layout
- `app/main.py`: FastAPI REST API, lifespan startup/shutdown, `Cache-Control: no-store` middleware
  for `/api/*`, iOS Shortcuts endpoints, MCP + OAuth 2.1 routers, static PWA mount.
- `app/mcp.py`: Streamable HTTP MCP JSON-RPC 2.0 endpoint (`/mcp`) with 21 read/write tools,
  fail-closed `wifi:read`/`wifi:write` scope enforcement, and immutable-`protected` guardrails.
- `app/mcp_auth.py`: Dual auth (`scrypt` static bearer token + OAuth 2.1 JWT), per-IP failed-attempt
  limiter (`CF-Connecting-IP` on loopback).
- `app/mcp_oauth.py`: OAuth 2.1 Authorization Server (RFC 9728/8414 metadata, rate-limited/capped
  RFC 7591 DCR, optional static client fallback, PKCE `S256` + CSRF consent form, HS256 `aud`-bound
  access tokens, rotating SHA-256-hashed refresh tokens with family-wide reuse revocation).
- `app/mcp_cli.py`: CLI (`mint-token` with `clip.exe` clipboard delivery, `revoke-oauth`, `status`).
- `app/config.py`: `.env` + environment variable settings (`SHM_*`), MAC normalization.
- `app/db.py`: SQLite schema initialization, idempotent column migrations (`favorite`, `vendor`),
  UTC timestamp helpers, audit logging, built-in `Everyone` group.
- `app/resolver.py`: Pure precedence & schedule engine (`resolve_all_devices`, `resolve_groups`,
  `is_schedule_active`, `resolve_manual_rule_window`, `pick_pending_rule`).
- `app/discovery.py`: Read-only AT&T BGW320 `http://192.168.1.254/cgi-bin/devices.ha` parser (10s
  timeout), active Scapy LAN ARP sweep, local OS ARP cache fallback, offline Scapy OUI vendor enrichment +
  randomized MAC detection, connection-type cleanup, auto-protection of gateway & all host PC NICs
  (`getmac` + Scapy), `BLACKHOLE_MAC` filtering/purge (`_is_real_lan_mac`), and router block
  confirmation (`get_gateway_blackholed_ips`).
- `app/reconciler.py`: Periodic (15s) + on-demand reconciler syncing desired DB state → `enforcement_state`
  and the active `BaseEnforcer`; per-device `enforcement_status()` for the UI and
  `_handle_enforcer_ip_change` (writes a moved device's new IP to the DB).
- `app/enforcers/`:
  - `base.py`: `BaseEnforcer` abstract interface (`sync`, `release_all`, `status`, `target_status`,
    optional `on_ip_change` hook) & `BlockedTarget` dataclass.
  - `noop.py`: Safe dry-run enforcer (default `SHM_ENFORCER=noop`).
  - `arp.py`: Native Windows Scapy + Npcap bidirectional ARP blackhole enforcer (`BLACKHOLE_MAC`,
    separate poison / probe / sniff threads, sticky liveness + router-side grace (gotcha #8),
    static active-store Windows gateway ARP pinning via `netsh`, L2 liveness probing so offline MACs
    are never flooded, reactive ARP sniffer that also follows blocked devices to new IPs
    (`_ip_overrides`), per-target status, non-blocking `sync()`, and ARP restoration on unblock/shutdown).
- `app/static/`: Zero-build-step phone-first PWA (`index.html`, `manifest.webmanifest`, `icon.svg`,
  `css/app.css`, `js/app.js`).
- `scripts/`:
  - `discover_bgw.py`: Standalone read-only discovery check against `192.168.1.254/cgi-bin/devices.ha`.
  - `test_arp_block.py`: Standalone 5-minute single-device ARP smoke test with clean ARP restoration.
  - `run_server.ps1`: Self-replacing, log-rotating unbuffered uvicorn launcher used by Task Scheduler.
  - `install_service.ps1` / `uninstall_service.ps1`: Register/remove the `SmartHomeManager` Windows
    Startup scheduled task (`NT AUTHORITY\SYSTEM`, highest privileges, no 72h timeout).
- `docs/data-model.md`: SQLite schema, precedence rules, overnight schedule math, and API contract.
  **Read it before touching data or resolver logic.**
- `tests/` (147 tests, all passing as of 2026-12-21):
  - `test_resolver.py`: precedence, overrides, schedules, DST, BGW HTML & vendor helpers, `ArpEnforcer`
    blackhole/guard tests.
  - `test_api.py`: end-to-end API, favorites, delete, legacy DB migration, shortcuts, panic, auth, and
    `no-store` cache headers.
  - `test_adversarial.py`: malformed input, unsafe MACs/IPs, stale-IP reuse, bad timezones, dangling
    references, enforcer guard edge cases, and the `BLACKHOLE_MAC` self-cancel regression.
  - `test_arp_liveness.py`: batched unicast probes, sticky liveness, router-side grace, start bursts,
    and the reconciler's `recently_active` flag.
  - `test_backup.py`: SQLite online `Database.backup_to()` snapshots and reconciler backup loop timing.
  - `test_enforcement_status.py`: per-device enforcement status codes, router confirmation, and
    blocked-device IP-change tracking (including unsafe-IP rejections).
  - `test_mcp.py`: static `scrypt` bearer auth, OAuth 2.1 discovery/DCR/PKCE/CSRF/refresh rotation &
    family reuse revocation/audience & expiry & revocation/scope enforcement/static client fallback,
    and read/write MCP tools + `protected` immutability guards.

## Critical Hard-Won Gotchas (Do Not Regress)
1. **Windows Npcap ARP loopback self-poisoning (`app/enforcers/arp.py`):**
   Npcap-injected spoofed ARP replies (`192.168.1.254 -> ...`) loop back into the Host PC's own
   Windows TCP/IP stack and overwrite Windows' gateway ARP entry unless `192.168.1.254 -> <gateway_mac>`
   is pinned as a static (`store=active`) neighbor on startup (`_pin_gateway_arp`). Never remove this,
   and always use `BLACKHOLE_MAC` (`02:53:48:4d:00:01`) rather than `host_mac` in spoofed ARP frames.
2. **Never flood offline MACs (`app/enforcers/arp.py`):**
   Sending `to_target` frames to offline MACs absent from the switch CAM table causes unknown-unicast
   flooding across the LAN. Only poison targets confirmed alive via harmless ARP `who-has` probes or
   caught waking up by the reactive ARP sniffer. Keep `sync()` non-blocking so HTTP responses return
   immediately over Tailscale.
3. **PowerShell 5.1 Task Scheduler quirks (`scripts/install_service.ps1`, `scripts/run_server.ps1`):**
   - `New-ScheduledTaskSettingsSet` in PS 5.1 does not accept `StopExisting`; use `-MultipleInstances Parallel`
     and let `run_server.ps1` kill any prior `app.main:app` / `run_server.ps1` processes so clicking
     **Run** in Task Scheduler cleanly restarts the server.
   - `uvicorn` logs `INFO` to `stderr`; under `$ErrorActionPreference = "Stop"`, PS 5.1 turns redirected
     native `stderr` into a terminating error. Keep `$ErrorActionPreference = "Continue"`, `python -u`,
     and `2>&1 | ForEach-Object { Add-Content ... }` in `run_server.ps1`.
4. **iOS WebKit caching (`app/main.py`, `app/static/js/app.js`):**
   Keep `Cache-Control: no-store` middleware on `/api/*`, `cache: "no-store"` + `?_t=<ts>` on
   `GET /api/state`, `visibilitychange` refresh, and bump `?v=N` on CSS/JS links in `index.html`
   whenever editing static assets.

5. **Never ARP-target a stale IP or a non-unicast MAC (`app/reconciler.py`, `app/discovery.py`,
   `app/enforcers/arp.py`):** ARP blocking blackholes an *IP* at the gateway, so a blocked offline device
   whose old DHCP lease now belongs to someone else would cut off the new owner. Discovery clears
   `last_ip` from stale records when an active device claims it, the reconciler only enforces the sole
   active claimant of a shared IP, the enforcer drops IPs claimed by multiple MACs, and liveness probes
   match on MAC (never on IP alone). Broadcast/multicast/null MACs are rejected at the API and in
   `_is_self_or_gateway` (a spoofed reply to `ff:ff:ff:ff:ff:ff` would take down the whole LAN).

6. **Never record `BLACKHOLE_MAC` as a device (`app/discovery.py`):** while a block works, the BGW320's
   own `devices.ha` lists the paused IP under `02:53:48:4d:00:01`. If discovery saves that, the fake
   device "claims" the IP, the stale-IP rule wipes the real device's `last_ip`, and the pause silently
   cancels itself within one discovery cycle. `_is_real_lan_mac` filters every discovery source and
   `_purge_blackhole_device_records` deletes any such record. The router's blackhole entries are kept only as
   confirmation that a block took effect (`get_gateway_blackholed_ips` → `enforcement.code = "confirmed"`).
   The BGW320 lists the blackhole MAC under only one IP at a time, so "confirmed" covers one paused device.

7. **Keep `SHM_ARP_INTERVAL` at 0.5 s (the enforcer's floor).** At 1.5 s a streaming box wired straight
   into the BGW320 kept streaming while paused: the router and the device refresh each other's real MACs
   with unicast ARP the host PC cannot see, and the gaps between re-poisons were enough to carry video.
   Wi-Fi devices were fine at 1.5 s. Verified live: 0.5 s stops the wired device.

8. **Don't let one missed probe lift a pause (`app/enforcers/arp.py`).** Dozing Wi-Fi tablets often miss
   a broadcast ARP probe or answer late. Keep: unicast + broadcast probes batched on the probe thread
   (never in the poison loop, whose 0.5 s cadence matters), `MISSES_BEFORE_OFFLINE` misses before
   "offline", and router-side-only poisoning during `GATEWAY_GRACE_SECONDS`. Router-side frames go only
   to the gateway's MAC, so they're safe for offline devices; `to_target` frames still need a live device.

9. **MCP / OAuth 2.1 security invariants (`app/mcp.py`, `app/mcp_oauth.py`):**
   - Never bypass `/oauth/authorize` in Cloudflare Access (it relies on the whole-host One-time PIN app).
   - Never add `form-action 'self'` to `/oauth/authorize`'s `Content-Security-Policy` (Chromium/Edge
     enforces `form-action` on the `302` redirect target and breaks OAuth callbacks).
   - Keep `protected` immutable via MCP, and keep `READ_TOOLS` as an explicit allowlist so any new MCP
     tool fails closed to `wifi:write`.
   - Keep `data/` git-ignored (`data/public_url.txt`, `data/mcp_token_hash.txt`, `data/oauth_signing_key.txt`,
     `data/oauth_store.json`).

## Working rules
- Ask before deviating from what the user asked for in the current phase.
- **Public repo safety.** Remote `origin` → https://github.com/nickweseman/smart_home_manager (PUBLIC repo).
  NEVER commit `.env`, `*.db`, `*.log`, real household MAC addresses, device names, SSIDs, IPs,
  Tailscale hostnames, the custom domain hostname, Cloudflare Access details/service tokens, or the
  BGW320 Device Access Code. Write "the custom domain" in repo docs.
- **Network safety.** Never remove self-lockout guards: the BGW320 gateway, all host PC NICs, and any
  device with `protected = 1` must NEVER be passed to an enforcer. Always preserve `POST /api/panic/release-all`.
- **Frontend hygiene.** Plain HTML/CSS/JS with no build step. All user- or router-supplied text
  interpolated into HTML must pass through `esc()`.
- **Testing.** Run `.\.venv\Scripts\pytest.exe` before calling work done. Run it from the repo root
  with no file arguments. To run a single file, use `.\.venv\Scripts\python.exe -m pytest tests/<file>.py`,
  because `pytest.exe tests/<file>.py` fails with `No module named 'app'`. Add unit tests for any new
  resolver, parser, enforcer, or API logic.
- **Git:** branch `master` (user prefers `master` over `main`), remote `origin` →
  https://github.com/nickweseman/smart_home_manager. Commit and push finished, tested work.

## Environment
- Windows 11 always-on PC, wired Ethernet to BGW320-500 (Wi-Fi disabled on host PC; mesh runs in AP mode).
- Native Windows Python 3.12 (`C:\programs\Python\Python312\python.exe`; WindowsApps `python.exe` stub
  shadows `python` in PATH — always invoke `.\.venv\Scripts\python.exe` / `.\.venv\Scripts\pytest.exe`)
  and **Npcap** (installed with *WinPcap API-compatible Mode*). Do NOT run `ArpEnforcer` inside WSL2 or Docker.
- Keep Windows IP forwarding **disabled** (default on Windows) so poisoned packets are dropped.
- Shells: Claude Code runs Git Bash; Windows PowerShell 5.1 has no `&&` (use `;`).
- Restarting the live service after code edits: right-click **`SmartHomeManager`** → **Run** in
  Task Scheduler (or `Start-ScheduledTask -TaskName SmartHomeManager` in Admin PowerShell). Claude Code's
  shell is not elevated, so `Start-ScheduledTask` fails with "Access is denied": ask the user to restart.
- Live `.env` must keep `SHM_ENFORCER=arp` and `SHM_ARP_INTERVAL=0.5`. The API token is in `.env`;
  read it locally for `curl` diagnostics against `http://127.0.0.1:8000`, never print or commit it.
- Live runtime files live outside OneDrive in `C:\ProgramData\SmartHomeManager\` (`smart_home_manager.db`,
  `data\`, and `logs\smart_home_manager.log`), configured via `SHM_DB_PATH`, `SHM_DATA_DIR`, and
  `SHM_LOG_DIR` in `.env`, with a clean daily SQLite backup written to the user's OneDrive backup
  folder via `SHM_BACKUP_PATH`.

## Decided: do not raise again
- **No hardware purchases** (no third-party router, no Raspberry Pi). Stay on AT&T BGW320-500 + existing always-on PC.
- **No AdGuard Home as primary blocker** (soft DNS block, bypassable by DoH/iCloud Private Relay, and
  turns PC reboots into whole-house DNS/DHCP outages).
- **No AT&T Smart Home Manager cloud API reverse-engineering** (brittle, MFA/ToS issues, enforces AT&T's 1-group model).
- **Enforcement order of preference:** ARP blackholing first (fail-open, instant cutoff); fall back to
  BGW320 `packetfilter.ha` adapter only if ARP proves flaky.
- **Remote access:** Cloudflare Tunnel + Cloudflare Access on the custom domain (single household
  email OTP `Allow` policy, 1-month session; webapp only, no Service Token), keeping Tailscale
  Serve as a private break-glass backup. The app stays natively on the always-on Windows PC (never
  Cloudflare Pages/cloud).
