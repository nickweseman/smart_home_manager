# Smart Home Manager

A self-hosted, phone-first LAN device & group pause controller (PWA) built to replace the AT&T Smart Home Manager iOS app on an **AT&T Fiber BGW320-500** with **$0 additional hardware**.

## Why
AT&T Smart Home Manager forces every device into a single rigid group — a device cannot exist both inside and outside a group, or belong to multiple groups. Smart Home Manager decouples **devices**, **groups**, and **pause rules** in SQLite so you can:

- Assign any device to **0, 1, or multiple** groups on demand.
- Pin key devices as **Favorite Devices** right below your groups on the **Groups** tab for fast individual pause/allow overrides.
- Pause a single device inside an active group without removing it from the group.
- Pause a whole group while keeping one specific device online (`Allow…` override, plus 1-tap `Re-pause (Group)` when done).
- Set timed pauses (`15m`, `30m`, `1h`, `2h`, custom) and recurring local-time schedules (including overnight bedtime schedules with DST support).
- Control everything from your iPhone or PC browser at home or remotely via **Cloudflare Tunnel + Cloudflare Access** (custom domain with HTTPS + One-Time PIN login) and/or **Tailscale** as a private break-glass backup.

## Architecture
- **Single Process:** FastAPI + SQLite + background reconciler running natively on an always-on Windows PC (wired Ethernet to the BGW320-500 recommended).
- **Pluggable Enforcer (`BaseEnforcer`):**
  - `noop` (default): Safe dry-run mode — logs what would be blocked without touching the network.
  - `arp`: Bidirectional ARP blackholing via Scapy + Npcap (instant cutoff, immune to DoH / iCloud Private Relay and VPNs, fails open if the PC reboots, and sends real ARP restoration frames on release). Re-poisons every 0.5 s and follows a paused device to a new IP the moment it shows up.
- **Read-Only Router Discovery:** Polls `http://192.168.1.254/cgi-bin/devices.ha` (no login required), plus an active LAN ARP sweep and the OS ARP table, auto-protecting the gateway and host PC from self-lockout.
- **"Is it really blocked?" status:** Every paused device shows whether the block is actually in effect (and why not, if it isn't); paused groups warn when a member is online but not blocked.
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

### 5. Always-On Windows Service & Remote Access

#### A. Run Automatically at Windows Startup (No Terminal Window)
From an **Administrator** PowerShell in the project folder (stop any manual `uvicorn` window first):
```powershell
.\scripts\install_service.ps1 -StartNow
```
This registers a `SmartHomeManager` Scheduled Task running as `NT AUTHORITY\SYSTEM` at boot (bound to `127.0.0.1:8000` loopback-only by default, with no 72-hour timeout and automatic restart on failure), writing logs to `smart_home_manager.log` (git-ignored).
- Restart anytime: right-click **`SmartHomeManager`** → **Run** in Task Scheduler (the launcher cleanly stops the old server process and starts a fresh one).
- Check logs: `Get-Content smart_home_manager.log -Tail 30 -Wait`
- Remove service: `.\scripts\uninstall_service.ps1`
- *(OneDrive tip: right-click the project folder in Explorer and choose **Always keep on this device** so `.venv` is never dehydrated.)*

#### B. Remote Access via Cloudflare Tunnel + Cloudflare Access (Recommended)
Serves the local Windows app on a custom domain with edge HTTPS while keeping the app on your LAN PC (zero open router ports) and blocking all unauthenticated traffic at Cloudflare's edge:
1. **Create the Cloudflare Access Application FIRST** (before adding the tunnel route so there is zero unauthenticated window):
   - In Cloudflare One (*Integrations → Identity providers*), ensure **One-time PIN** is enabled.
   - Under *Access controls → Applications*, create a **Self-hosted** application covering the entire custom domain (leave Path blank so `/` and all `/api/*`, including `/api/health`, are protected).
   - Add a single `Allow` policy for your household email(s), select **One-time PIN** as the login method (most reliable inside an iOS standalone Home Screen PWA), and set **Session Duration** to `1 month`.
2. **Add a Tunnel Route** (*Networking → Tunnels → your PC's `cloudflared` tunnel → Routes*):
   - Point the custom domain to `http://127.0.0.1:8000`.
3. **Verify** that unauthenticated requests to `/` and `/api/health` return `302` to Cloudflare Access, then open the custom domain in Safari on your iPhone, sign in with OTP, and tap **Share → Add to Home Screen** (and sign in once inside the standalone PWA).

#### C. Private Break-Glass Backup via Tailscale Serve (Zero Open Ports)
1. Install [Tailscale](https://tailscale.com/download) on this Windows PC and on your iPhone, and sign into the same account on both.
2. On the Windows PC, run once:
   ```powershell
   tailscale serve --bg 8000
   ```
   *(If prompted to enable HTTPS / Serve in your Tailscale Admin Console, click the link Tailscale prints to enable it once — after that, `--bg` persists automatically across reboots and proxies over `127.0.0.1:8000`.)*

### 6. Run Tests
```powershell
.\.venv\Scripts\pytest.exe
```

---

## Troubleshooting: a paused device keeps working
Check the second badge on the device card (next to **Paused**):

| Badge | Meaning |
|---|---|
| **Blocking ✓** | Block packets are going out and the router confirms it (the router can only confirm one paused device at a time). |
| **Blocking** | Device is online and block packets are going out. |
| **Not blocking yet** | Device looks online but isn't answering on its known IP. |
| **Waiting** | Device is offline; blocking starts the moment it comes back. |
| **Not blocking** | No IP is known, or another device record claims the same IP. |

Common reasons a paused device still seems to work:
- **Video buffers.** Streaming apps hold minutes of video. Test by opening *new* content, not by watching something already playing.
- **Multiple network adapters.** A device's Wi-Fi and Ethernet have different MACs; put both in the group.
- **Private / rotating Wi-Fi addresses** on phones and tablets show up as new devices outside your groups.
- **Local traffic** (Plex/NAS, casting, local game streaming) is never blocked: only internet access is cut.
- **Other routes out:** cellular data, hotspots, a travel router, or IPv6 if it gets re-enabled on the BGW320.
- **The host PC is off or asleep:** the app fails open, so pauses are lifted while it is down.
- **`SHM_ARP_INTERVAL` above 0.5:** wired devices on the BGW320 can keep streaming in the gaps between re-poisons.
