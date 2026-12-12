# Smart Home Manager

A self-hosted, phone-first LAN device & group pause controller (PWA) built to replace the AT&T Smart Home Manager iOS app on an **AT&T Fiber BGW320-500** with **$0 additional hardware**.

## Why
AT&T Smart Home Manager forces every device into a single rigid group — a device cannot exist both inside and outside a group, or belong to multiple groups. Smart Home Manager decouples **devices**, **groups**, and **pause rules** in SQLite so you can:

- Assign any device to **0, 1, or multiple** groups on demand.
- Pause a single device inside an active group without removing it from the group.
- Pause a whole group while keeping one specific device online (individual override/exemption).
- Set timed pauses (`15m`, `30m`, `1h`, `2h`, custom) and recurring local-time schedules (including overnight bedtime schedules with DST support).
- Control everything from your iPhone at home or remotely via **Tailscale** + iOS Home Screen PWA + **iOS Shortcuts / Siri**.

## Architecture
- **Single Process:** FastAPI + SQLite + background reconciler running natively on an always-on Windows PC (wired Ethernet to the BGW320-500 recommended).
- **Pluggable Enforcer (`BaseEnforcer`):**
  - `noop` (default): Safe dry-run mode — logs what would be blocked without touching the network.
  - `arp`: Bidirectional ARP blackholing via Scapy + Npcap (instant cutoff, immune to DoH / iCloud Private Relay, fails open if the PC reboots, and sends real ARP restoration frames on release).
- **Read-Only Router Discovery:** Polls `http://192.168.1.254/cgi-bin/devices.ha` (no login required) with OS ARP-table fallback, auto-protecting the gateway and host PC from self-lockout.
- **No Frontend Build Step:** Plain HTML/CSS/JS mobile-first PWA served from `app/static/`.

See [docs/data-model.md](docs/data-model.md) for the full SQLite schema, precedence rules, and API contract.

---

## Setup (Windows 11)

### 1. Prerequisites
1. **Python 3.11+** (native Windows install — do **not** run `ArpEnforcer` inside WSL2 or Docker Desktop).
2. **Npcap** (for live ARP enforcement): install from [npcap.com](https://npcap.com/) with **"Install Npcap in WinPcap API-compatible Mode"** checked.
3. **Disable IPv6 on the BGW320-500** (`http://192.168.1.254` → *Home Network → IPv6 → Off*). IPv6 is the #1 silent bypass for IPv4-based LAN controls.

### 2. Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

*(If Windows maps `python` to the Microsoft Store stub, call your real Python binary explicitly, e.g. `C:\programs\Python\Python312\python.exe -m venv .venv`.)*

### 3. Phase 0 — Verify on Your LAN Before Enabling Live Mode
1. **Test read-only BGW320 device discovery:**
   ```powershell
   python scripts/discover_bgw.py
   ```
2. **Test single-device ARP pause** (run PowerShell **as Administrator**) against one Wi-Fi device streaming YouTube:
   ```powershell
   python scripts/test_arp_block.py --ip 192.168.1.XXX --mac aa:bb:cc:dd:ee:ff
   ```
   Confirm the stream stalls within a few seconds and recovers cleanly when you press `Ctrl+C`.

### 4. Run the Webapp
Start in safe dry-run mode (`SHM_ENFORCER=noop` in `.env`):
```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser, mark your own phone(s) as **Protected**, create your groups, and verify toggles.

When ready for live enforcement, set `SHM_ENFORCER=arp` in `.env` and run from an **Administrator** terminal (keep Windows IP forwarding disabled — the Windows default).

### 5. Remote Access (Phase 2)
Install [Tailscale](https://tailscale.com/) on the Windows PC and your iPhone, then expose the local app privately on your tailnet:
```powershell
tailscale serve 8000
```
Open the resulting `https://<pc-name>.<tailnet>.ts.net` URL in Safari on your iPhone and tap **Share → Add to Home Screen**.

### 6. Run Tests
```powershell
pytest
```
