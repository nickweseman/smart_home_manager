# AGENTS.md

Smart Home Manager: a self-hosted, phone-first LAN device & group pause controller (PWA) designed to
replace the AT&T Smart Home Manager iOS app on an AT&T Fiber **BGW320-500** with **$0 additional hardware**.

Single FastAPI + SQLite process running natively on an always-on Windows PC on the home LAN, with a
pluggable `BaseEnforcer` backend (starting with ARP blackholing via Npcap + Scapy, read-only BGW320
`devices.ha` discovery, and Tailscale remote access). No frontend build step.

The work goes in phases; do one phase at a time and stop for the user's check.

## Status
- **Phase 0 (project scaffold & ARP feasibility verification):** **DONE & VERIFIED.**
  1. IPv6 disabled on BGW320-500 (`http://192.168.1.254/cgi-bin/ip6lan.ha`).
  2. Read-only `scripts/discover_bgw.py` verified against live BGW320 `devices.ha`.
  3. Live `scripts/test_arp_block.py` verified from wired Ethernet PC against a Wi-Fi laptop behind
     the BGW320 + AP-mode mesh: streaming stopped cleanly once buffer drained and recovered nearly
     immediately on `Ctrl+C`.
- **Phase 1 (core webapp, SQLite, reconciler, ARP enforcer, mobile PWA):** **DONE & VERIFIED.**
  - Live group/device pause, Favorite Devices on Groups tab, OUI vendor naming, smart sorting,
    and device deletion verified on live LAN with `SHM_ENFORCER=arp`.
- **Phase 2 (remote access & Windows service):** **IN PROGRESS** — Windows Task Scheduler startup
  scripts (`scripts/install_service.ps1`, `scripts/uninstall_service.ps1`, `scripts/run_server.ps1`)
  and PWA icon/docs added; ready for Tailscale (`tailscale serve --bg 8000`), iOS Home Screen PWA
  (+ optional iOS Shortcuts), and service installation verification.
- **Fallback (no longer needed unless edge cases appear):** `app/enforcers/bgw_packetfilter.py`
  behind `BaseEnforcer` remains an option without touching the DB schema, resolver, API, or UI.

## Layout
- `app/main.py`: FastAPI REST API, lifespan startup/shutdown, iOS Shortcuts endpoints, static PWA mount.
- `app/config.py`: `.env` + environment variable settings (`SHM_*`), MAC normalization.
- `app/db.py`: SQLite schema initialization, UTC timestamp helpers, audit logging, built-in `Everyone` group.
- `app/resolver.py`: Pure precedence & schedule engine (`resolve_all_devices`, `is_schedule_active`).
- `app/discovery.py`: Read-only AT&T BGW320 `http://192.168.1.254/cgi-bin/devices.ha` parser + local
  OS ARP cache fallback + auto-protection of gateway and host PC.
- `app/reconciler.py`: Periodic (15s) + on-demand reconciler syncing desired DB state → `enforcement_state`
  and the active `BaseEnforcer`.
- `app/enforcers/`:
  - `base.py`: `BaseEnforcer` abstract interface & `BlockedTarget` dataclass.
  - `noop.py`: Safe dry-run enforcer (default `SHM_ENFORCER=noop`).
  - `arp.py`: Native Windows Scapy + Npcap bidirectional ARP blackhole enforcer + reactive ARP sniffer
    + restoration packets on unblock/shutdown.
- `app/static/`: Zero-build-step phone-first PWA (`index.html`, `manifest.webmanifest`, `css/app.css`, `js/app.js`).
- `scripts/`:
  - `discover_bgw.py`: Standalone read-only discovery check against `192.168.1.254/cgi-bin/devices.ha`.
  - `test_arp_block.py`: Standalone 5-minute single-device ARP smoke test with clean ARP restoration.
  - `run_server.ps1`: Log-rotating uvicorn launcher used by Task Scheduler.
  - `install_service.ps1` / `uninstall_service.ps1`: Register/remove the `SmartHomeManager` Windows
    Startup scheduled task (`NT AUTHORITY\SYSTEM`, highest privileges, no 72h timeout).
- `docs/data-model.md`: SQLite schema, precedence rules, overnight schedule math, and API contract.
  **Read it before touching data or resolver logic.**
- `tests/test_resolver.py`: `pytest` unit tests for precedence, overrides, schedules, DST, and BGW HTML parsing.

## Working rules
- Ask before deviating from what the user asked for in the current phase.
- **Public repo safety.** Remote `origin` → https://github.com/nickweseman/smart_home_manager (PUBLIC repo).
  NEVER commit `.env`, `*.db`, real household MAC addresses, device names, IPs, Tailscale hostnames,
  or the BGW320 Device Access Code.
- **Network safety.** Never remove self-lockout guards: the BGW320 gateway, the host PC, and any
  device with `protected = 1` must NEVER be passed to an enforcer. Always provide and preserve the
  `POST /api/panic/release-all` escape hatch.
- **Frontend hygiene.** Plain HTML/CSS/JS with no build step. All user- or router-supplied text
  interpolated into HTML must pass through `esc()`.
- **Testing.** Run `pytest` before calling work done. Add unit tests for any new resolver, parser,
  or API logic.
- **Git:** branch `master` (user prefers `master` over `main`), remote `origin` →
  https://github.com/nickweseman/smart_home_manager. Commit and push finished, tested work.

## Environment
- Windows 11 always-on PC (wired Ethernet to BGW320-500 strongly recommended for ARP enforcement).
- Run natively on Windows with Python 3.11+ and **Npcap** (installed with *WinPcap API-compatible Mode*).
  Do NOT run `ArpEnforcer` inside WSL2 or Docker Desktop — neither has raw L2 Ethernet access to the LAN.
- Keep Windows IP forwarding **disabled** (default on Windows) so poisoned packets are dropped.
- Shells: Claude Code runs Git Bash; Windows PowerShell 5.1 has no `&&` (use `;`).
- `python -m venv .venv`; `.\.venv\Scripts\Activate.ps1`; `pip install -r requirements.txt`; `pytest`.

## Decided: do not raise again
- **No hardware purchases** (no third-party router, no Raspberry Pi). Stay on AT&T BGW320-500 + existing always-on PC.
- **No AdGuard Home as primary blocker** (soft DNS block, bypassable by DoH/iCloud Private Relay, and
  turns PC reboots into whole-house DNS/DHCP outages).
- **No AT&T Smart Home Manager cloud API reverse-engineering** (brittle, MFA/ToS issues, enforces AT&T's 1-group model).
- **Enforcement order of preference:** ARP blackholing first (fail-open, instant cutoff); fall back to
  BGW320 `packetfilter.ha` adapter only if ARP proves flaky on BGW320 Wi-Fi.
- **Remote access:** Tailscale (`tailscale serve`) over Cloudflare Tunnel so no public URL is exposed.
