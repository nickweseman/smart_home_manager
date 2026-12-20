from __future__ import annotations

import logging
import ipaddress
import os
import re
import subprocess
import threading
import time
from dataclasses import replace

from app.config import is_valid_unicast_mac, normalize_mac
from app.enforcers.base import BaseEnforcer, BlockedTarget

logger = logging.getLogger("shm.enforcer.arp")

_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")

# Dedicated locally-administered unicast blackhole MAC so the Host PC's real MAC
# is NEVER associated with the gateway IP (192.168.1.254) on the BGW320/switch.
BLACKHOLE_MAC = "02:53:48:4d:00:01"

# Liveness: a paused device counts as online (poison both sides) until it misses
# MISSES_BEFORE_OFFLINE probes in a row. A single late reply from a dozing Wi-Fi tablet
# used to drop the block for minutes at a time, which is what let kids keep streaming.
ALIVE_TTL_SECONDS = 90.0
ALIVE_REPROBE_INTERVAL = 20.0
PROBE_RETRY_INTERVAL = 5.0
OFFLINE_PROBE_INTERVAL = 10.0
MISSES_BEFORE_OFFLINE = 3
PROBE_TIMEOUT = 1.0
# After a device stops answering, keep poisoning the router's entry for it (frames go only
# to the gateway's MAC, so nothing floods) so it can't quietly resume when it wakes up.
GATEWAY_GRACE_SECONDS = 300.0
# When a device is first seen online, re-poison quickly for a few seconds to win the race
# against its own and the router's ARP refreshes (Linux ignores replies within 1 s locktime).
BURST_SECONDS = 3.0
BURST_INTERVAL = 0.15


def lookup_arp_table_mac(ip: str) -> str:
    """Fallback lookup of a LAN IP's MAC address in the local OS ARP cache."""
    try:
        proc = subprocess.run(
            ["arp", "-a", ip],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except OSError:
        return ""
    for line in proc.stdout.splitlines():
        if ip in line:
            match = _MAC_RE.search(line)
            if match:
                return normalize_mac(match.group(0))
    return ""


class ArpEnforcer(BaseEnforcer):
    """Bidirectional ARP blackhole enforcer using Scapy + Npcap on native Windows.

    Safety & reliability design:
    - Uses a dedicated blackhole MAC (`BLACKHOLE_MAC`) instead of the host PC's MAC so
      the gateway/switch never associates the host PC with the gateway IP.
    - Only sends `to_target` poison frames to devices confirmed alive on L2 (via harmless
      ARP `who-has` probes or our reactive ARP sniffer). Skipping offline MACs prevents
      unknown-unicast switch flooding of `192.168.1.254` frames across the LAN/gateway.
    - Sniffs ARP requests from blocked MACs to immediately mark waking devices alive and
      blackhole them within milliseconds.
    - Sends real ARP restoration bursts on unblock, release_all, and shutdown for ~1s
      recovery, and fails open if the process or PC stops.
    """

    name = "arp"

    def __init__(
        self,
        gateway_ip: str,
        interface: str = "",
        interval: float = 0.5,
    ) -> None:
        self.gateway_ip = gateway_ip
        self.interface = interface
        self.interval = max(0.5, interval)

        self._lock = threading.Lock()
        self._targets: dict[str, BlockedTarget] = {}
        self._alive_until: dict[str, float] = {}
        self._last_probe: dict[str, float] = {}
        self._poisoned_macs: set[str] = set()
        self._pending_restore: list[BlockedTarget] = []
        self._last_poison_at: dict[str, float] = {}
        self._missed_probes: dict[str, int] = {}
        self._grace_until: dict[str, float] = {}
        self._burst_until: dict[str, float] = {}
        # mac -> (old_ip, new_ip): IP changes seen by the sniffer before discovery catches up
        self._ip_overrides: dict[str, tuple[str, str]] = {}

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._probe_wake = threading.Event()
        self._poison_thread: threading.Thread | None = None
        self._probe_thread: threading.Thread | None = None
        self._sniff_thread: threading.Thread | None = None

        self.gateway_mac: str = ""
        self.host_ip: str = ""
        self.host_mac: str = ""
        self._resolved_iface: str = ""
        self._pinned_if_index: int | None = None
        self._last_error: str = ""
        self._scapy: dict | None = None

    def _import_scapy(self) -> dict:
        if self._scapy is None:
            from scapy.all import ARP, Ether, conf, get_if_addr, get_if_hwaddr, sendp, sniff, srp

            self._scapy = {
                "ARP": ARP,
                "Ether": Ether,
                "conf": conf,
                "get_if_addr": get_if_addr,
                "get_if_hwaddr": get_if_hwaddr,
                "sendp": sendp,
                "sniff": sniff,
                "srp": srp,
            }
        return self._scapy

    def _resolve_network_context(self) -> None:
        sc = self._import_scapy()
        conf = sc["conf"]
        iface = self.interface or str(conf.route.route(self.gateway_ip)[0] or conf.iface)
        self._resolved_iface = iface
        self.host_ip = str(sc["get_if_addr"](iface) or "")
        self.host_mac = normalize_mac(str(sc["get_if_hwaddr"](iface) or ""))

        Ether = sc["Ether"]
        ARP = sc["ARP"]
        srp = sc["srp"]

        gw_mac = ""
        try:
            ans, _ = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.gateway_ip),
                iface=iface,
                timeout=2,
                retry=2,
                verbose=False,
            )
            for _, recv in ans:
                gw_mac = normalize_mac(recv.hwsrc)
                break
        except Exception as exc:
            logger.warning("Scapy ARP lookup for gateway %s failed: %s", self.gateway_ip, exc)

        if not gw_mac:
            gw_mac = lookup_arp_table_mac(self.gateway_ip)

        if not gw_mac:
            raise RuntimeError(
                f"Could not resolve MAC address for gateway {self.gateway_ip} on interface {iface!r}. "
                "Verify Npcap is installed (WinPcap API-compatible mode) and run as Administrator."
            )

        self.gateway_mac = gw_mac
        self._pin_gateway_arp()
        logger.info(
            "ArpEnforcer initialized: iface=%s host=%s (%s) gateway=%s (%s) blackhole=%s",
            self._resolved_iface,
            self.host_ip,
            self.host_mac,
            self.gateway_ip,
            self.gateway_mac,
            BLACKHOLE_MAC,
        )

    def _get_windows_if_index(self) -> int | None:
        if os.name != "nt":
            return None
        try:
            sc = self._import_scapy()
            conf = sc["conf"]
            for dev in conf.ifaces.values():
                if (
                    getattr(dev, "network_name", "") == self._resolved_iface
                    or getattr(dev, "name", "") == self._resolved_iface
                    or (self.host_ip and getattr(dev, "ip", "") == self.host_ip)
                ):
                    idx = getattr(dev, "index", None)
                    if idx is not None:
                        return int(idx)
        except Exception:
            pass
        return None

    def _pin_gateway_arp(self) -> None:
        """Pin the real gateway MAC as a static (active-store) Windows ARP neighbor.

        Npcap-injected spoofed ARP frames loop back into the local Windows TCP/IP stack;
        without pinning the gateway entry as Permanent, Windows overwrites its own
        gateway ARP entry and cuts off the Host PC's internet and Tailscale tunnel.
        """
        if os.name != "nt" or not self.gateway_ip or not self.gateway_mac:
            return
        mac_dashes = self.gateway_mac.replace(":", "-")
        idx = self._get_windows_if_index()
        self._pinned_if_index = idx
        if idx is not None:
            for verb in ("set", "add"):
                res = subprocess.run(
                    [
                        "netsh",
                        "interface",
                        "ipv4",
                        verb,
                        "neighbors",
                        str(idx),
                        self.gateway_ip,
                        mac_dashes,
                        "store=active",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if res.returncode == 0:
                    logger.info(
                        "Pinned static host ARP entry: %s -> %s (ifIndex=%s, store=active)",
                        self.gateway_ip,
                        self.gateway_mac,
                        idx,
                    )
                    return

        cmd = ["arp", "-s", self.gateway_ip, mac_dashes]
        if self.host_ip:
            cmd.append(self.host_ip)
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        if res.returncode == 0:
            logger.info(
                "Pinned static host ARP entry via arp -s: %s -> %s",
                self.gateway_ip,
                self.gateway_mac,
            )
        else:
            logger.warning(
                "Could not pin static host ARP entry for gateway %s: %s %s",
                self.gateway_ip,
                res.stdout.strip(),
                res.stderr.strip(),
            )

    def _unpin_gateway_arp(self) -> None:
        if os.name != "nt" or not self.gateway_ip or self._pinned_if_index is None:
            return
        subprocess.run(
            [
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "neighbors",
                str(self._pinned_if_index),
                self.gateway_ip,
                "store=active",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

    def _is_self_or_gateway(self, target: BlockedTarget) -> bool:
        mac = normalize_mac(target.mac)
        if not target.ip or not mac:
            return True
        # Broadcast/multicast/null destinations would poison every host on the LAN.
        if not is_valid_unicast_mac(mac):
            return True
        if target.ip in (self.gateway_ip, self.host_ip):
            return True
        if mac in (self.gateway_mac, self.host_mac, BLACKHOLE_MAC):
            return True
        return False

    def _is_acceptable_new_ip(self, ip: str, mac: str) -> bool:
        """Can a blocked target that is *sending* ARP from `ip` safely be moved to it?

        Caller holds self._lock. Rejects DAD probes (0.0.0.0), non-LAN addresses, the
        gateway/host IPs, and any IP another blocked target already holds.
        """
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local:
            return False
        if not addr.is_private or str(addr).endswith(".255"):
            return False
        if ip in (self.gateway_ip, self.host_ip):
            return False
        if self.gateway_ip:
            try:
                lan = ipaddress.IPv4Network(f"{self.gateway_ip}/24", strict=False)
                if addr not in lan:
                    return False
            except ValueError:
                return False
        return not any(t.ip == ip and t.mac != mac for t in self._targets.values())

    def _probe_target_alive(self, target: BlockedTarget) -> bool:
        """Check whether one `target` is currently online on L2."""
        return normalize_mac(target.mac) in self._probe_targets_alive([target])

    def _probe_targets_alive(self, targets: list[BlockedTarget]) -> set[str]:
        """ARP who-has every target in one batch; return the MACs that answered.

        Each target gets a unicast probe (the Wi-Fi AP buffers it for a power-saving client
        and delivers it, unlike broadcasts that dozing tablets often miss) plus a broadcast
        one. A who-has is harmless even if the switch floods it, unlike poison frames.
        """
        targets = [t for t in targets if t.ip and t.mac]
        if not targets or not self._resolved_iface:
            return set()
        sc = self._import_scapy()
        Ether = sc["Ether"]
        ARP = sc["ARP"]
        srp = sc["srp"]
        wanted = {normalize_mac(t.mac) for t in targets}
        pkts = []
        for t in targets:
            pkts.append(Ether(dst=normalize_mac(t.mac)) / ARP(pdst=t.ip))
            pkts.append(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=t.ip))
        seen: set[str] = set()
        try:
            ans, _ = srp(
                pkts,
                iface=self._resolved_iface,
                timeout=PROBE_TIMEOUT,
                retry=0,
                verbose=False,
            )
            for _, recv in ans:
                # Match on MAC only: if another device has since been leased a target's IP,
                # its reply must not mark the (offline) target alive, or we'd unicast-flood
                # the stale MAC and blackhole the new owner's IP at the gateway.
                mac = normalize_mac(recv.hwsrc)
                if mac in wanted:
                    seen.add(mac)
        except Exception as exc:
            self._last_error = str(exc)
        return seen

    def _mark_alive_locked(self, mac: str, now: float) -> bool:
        """Record that `mac` is online. Caller holds self._lock. Returns True if newly online."""
        newly = now >= self._alive_until.get(mac, 0.0)
        self._alive_until[mac] = now + ALIVE_TTL_SECONDS
        self._grace_until[mac] = now + ALIVE_TTL_SECONDS + GATEWAY_GRACE_SECONDS
        self._missed_probes.pop(mac, None)
        if newly:
            self._burst_until[mac] = now + BURST_SECONDS
        return newly

    def _apply_probe_results(self, probed: list[BlockedTarget], seen: set[str], now: float) -> None:
        newly_alive: list[BlockedTarget] = []
        went_offline: list[BlockedTarget] = []
        with self._lock:
            for t in probed:
                current = self._targets.get(t.mac)
                if current is None:
                    continue  # unpaused while we were probing
                if t.mac in seen:
                    if self._mark_alive_locked(t.mac, now):
                        newly_alive.append(current)
                elif now < self._alive_until.get(t.mac, 0.0):
                    misses = self._missed_probes.get(t.mac, 0) + 1
                    if misses >= MISSES_BEFORE_OFFLINE:
                        self._alive_until.pop(t.mac, None)
                        self._missed_probes.pop(t.mac, None)
                        went_offline.append(current)
                    else:
                        self._missed_probes[t.mac] = misses
        for t in newly_alive:
            logger.info("ARP target online — actively pausing %s (%s / %s)", t.name, t.mac, t.ip)
        for t in went_offline:
            logger.info(
                "ARP target stopped answering — router side stays blocked for %ds: %s (%s / %s)",
                int(GATEWAY_GRACE_SECONDS),
                t.name,
                t.mac,
                t.ip,
            )
        if newly_alive:
            self._wake_event.set()

    def _due_probes(self, now: float) -> list[BlockedTarget]:
        due: list[BlockedTarget] = []
        with self._lock:
            for mac, t in self._targets.items():
                last = self._last_probe.get(mac)
                if now < self._alive_until.get(mac, 0.0):
                    interval = (
                        PROBE_RETRY_INTERVAL if self._missed_probes.get(mac) else ALIVE_REPROBE_INTERVAL
                    )
                else:
                    interval = OFFLINE_PROBE_INTERVAL
                if last is None or (now - last) >= interval:
                    self._last_probe[mac] = now
                    due.append(t)
        return due

    def _probe_loop(self) -> None:
        while not self._stop_event.is_set():
            self._probe_wake.clear()
            try:
                due = self._due_probes(time.monotonic())
                if due:
                    seen = self._probe_targets_alive(due)
                    self._apply_probe_results(due, seen, time.monotonic())
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("ARP probe pass failed: %s", exc)
            self._probe_wake.wait(1.0)

    def _poison_target(self, target: BlockedTarget) -> None:
        """Poison both sides. Only for targets confirmed alive (never flood offline MACs)."""
        self._send_poison(target, to_target=True)

    def _poison_gateway_side(self, target: BlockedTarget) -> None:
        """Poison only the router's entry for `target`; safe for offline MACs (no flooding)."""
        self._send_poison(target, to_target=False)

    def _send_poison(self, target: BlockedTarget, to_target: bool) -> None:
        if not self.gateway_mac or not self.host_mac or self._is_self_or_gateway(target):
            return
        sc = self._import_scapy()
        Ether = sc["Ether"]
        ARP = sc["ARP"]
        sendp = sc["sendp"]

        frames = []
        if to_target:
            # 1. Tell live target: gateway IP is at BLACKHOLE_MAC (never host_mac)
            frames.append(
                Ether(src=BLACKHOLE_MAC, dst=target.mac)
                / ARP(
                    op=2,
                    pdst=target.ip,
                    hwdst=target.mac,
                    psrc=self.gateway_ip,
                    hwsrc=BLACKHOLE_MAC,
                )
            )
        # 2. Tell gateway: target IP is at BLACKHOLE_MAC (never host_mac)
        frames.append(
            Ether(src=BLACKHOLE_MAC, dst=self.gateway_mac)
            / ARP(
                op=2,
                pdst=self.gateway_ip,
                hwdst=self.gateway_mac,
                psrc=target.ip,
                hwsrc=BLACKHOLE_MAC,
            )
        )
        sendp(frames, iface=self._resolved_iface, verbose=False)
        with self._lock:
            self._poisoned_macs.add(target.mac)
            self._last_poison_at[target.mac] = time.monotonic()

    def _restore_target(self, target: BlockedTarget, count: int = 5) -> None:
        if not self.gateway_mac or not target.ip or not target.mac:
            return
        sc = self._import_scapy()
        Ether = sc["Ether"]
        ARP = sc["ARP"]
        sendp = sc["sendp"]

        restore_target = Ether(dst=target.mac) / ARP(
            op=2,
            pdst=target.ip,
            hwdst=target.mac,
            psrc=self.gateway_ip,
            hwsrc=self.gateway_mac,
        )
        restore_gateway = Ether(dst=self.gateway_mac) / ARP(
            op=2,
            pdst=self.gateway_ip,
            hwdst=self.gateway_mac,
            psrc=target.ip,
            hwsrc=target.mac,
        )
        for _ in range(count):
            sendp([restore_target, restore_gateway], iface=self._resolved_iface, verbose=False)
            time.sleep(0.05)

    def _drain_pending_restores(self) -> None:
        with self._lock:
            to_restore = list(self._pending_restore)
            self._pending_restore.clear()
        for target in to_restore:
            logger.info("ARP UNBLOCK (restoring) %s (%s / %s)", target.name, target.mac, target.ip)
            try:
                self._restore_target(target)
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("ARP restore failed for %s: %s", target.mac, exc)

    def _poison_plan(self, now: float) -> tuple[list[BlockedTarget], list[BlockedTarget], bool]:
        """(alive targets: both sides, sleeping targets: router side only, bursting?)."""
        full: list[BlockedTarget] = []
        router_only: list[BlockedTarget] = []
        bursting = False
        with self._lock:
            for mac, t in self._targets.items():
                if now < self._alive_until.get(mac, 0.0):
                    full.append(t)
                    if now < self._burst_until.get(mac, 0.0):
                        bursting = True
                elif now < self._grace_until.get(mac, 0.0):
                    router_only.append(t)
        return full, router_only, bursting

    def _poison_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.clear()
            self._drain_pending_restores()

            full, router_only, bursting = self._poison_plan(time.monotonic())
            for target, both_sides in [(t, True) for t in full] + [(t, False) for t in router_only]:
                if self._stop_event.is_set():
                    break
                try:
                    if both_sides:
                        self._poison_target(target)
                    else:
                        self._poison_gateway_side(target)
                except Exception as exc:
                    self._last_error = str(exc)
                    logger.warning(
                        "ARP poison failed for %s (%s): %s", target.name, target.ip, exc
                    )

            self._wake_event.wait(BURST_INTERVAL if bursting else self.interval)

    def _handle_sniffed_arp(self, pkt) -> None:
        sc = self._import_scapy()
        ARP = sc["ARP"]
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        op = getattr(arp, "op", None)
        if op not in (1, 2):
            return

        src_mac = normalize_mac(getattr(arp, "hwsrc", ""))
        pdst = str(getattr(arp, "pdst", ""))
        psrc = str(getattr(arp, "psrc", ""))

        target: BlockedTarget | None = None
        router_only: BlockedTarget | None = None
        mark_alive = False
        newly_alive = False
        ip_change: tuple[BlockedTarget, str] | None = None
        with self._lock:
            if src_mac in self._targets:
                current = self._targets[src_mac]
                if psrc and psrc != current.ip and self._is_acceptable_new_ip(psrc, src_mac):
                    moved = replace(current, ip=psrc)
                    self._targets[src_mac] = moved
                    self._ip_overrides[src_mac] = (current.ip, psrc)
                    ip_change = (current, psrc)
                target = self._targets[src_mac]
                mark_alive = True
                newly_alive = self._mark_alive_locked(src_mac, time.monotonic())
            elif op == 1 and src_mac == self.gateway_mac:
                now = time.monotonic()
                for candidate in self._targets.values():
                    if candidate.ip != pdst:
                        continue
                    if now < self._alive_until.get(candidate.mac, 0.0):
                        target = candidate
                    elif now < self._grace_until.get(candidate.mac, 0.0):
                        router_only = candidate
                    break

        if ip_change is not None:
            old, new_ip = ip_change
            logger.info(
                "ARP blocked target changed IP — now pausing %s (%s) at %s (was %s)",
                old.name,
                old.mac,
                new_ip,
                old.ip,
            )
            callback = self.on_ip_change
            if callback is not None:
                try:
                    callback(old.device_id, old.mac, old.ip, new_ip)
                except Exception as exc:
                    logger.warning("on_ip_change callback failed for %s: %s", old.mac, exc)

        if target is not None and mark_alive and newly_alive:
            logger.info(
                "ARP target online (sniffed) — actively pausing %s (%s / %s)",
                target.name,
                target.mac,
                target.ip,
            )

        if target is not None and (mark_alive or op == 1):
            try:
                self._poison_target(target)
            except Exception as exc:
                self._last_error = str(exc)
        elif router_only is not None:
            # The router is re-resolving a sleeping paused device: answer it first.
            try:
                self._poison_gateway_side(router_only)
            except Exception as exc:
                self._last_error = str(exc)
        if newly_alive:
            self._wake_event.set()

    def _sniff_loop(self) -> None:
        sc = self._import_scapy()
        sniff = sc["sniff"]
        while not self._stop_event.is_set():
            try:
                sniff(
                    iface=self._resolved_iface,
                    filter="arp",
                    prn=self._handle_sniffed_arp,
                    store=False,
                    timeout=2,
                )
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("ARP sniffer error (retrying): %s", exc)
                self._stop_event.wait(3)

    def start(self) -> None:
        self._resolve_network_context()
        self._stop_event.clear()
        self._wake_event.clear()
        self._poison_thread = threading.Thread(
            target=self._poison_loop, name="shm-arp-poison", daemon=True
        )
        self._sniff_thread = threading.Thread(
            target=self._sniff_loop, name="shm-arp-sniff", daemon=True
        )
        # Probing runs on its own thread: a 1 s probe wait must never pause re-poisoning.
        self._probe_thread = threading.Thread(
            target=self._probe_loop, name="shm-arp-probe", daemon=True
        )
        self._poison_thread.start()
        self._sniff_thread.start()
        self._probe_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        self._probe_wake.set()
        self.release_all()
        if self._poison_thread and self._poison_thread.is_alive():
            self._poison_thread.join(timeout=3)
        if self._sniff_thread and self._sniff_thread.is_alive():
            self._sniff_thread.join(timeout=3)
        if self._probe_thread and self._probe_thread.is_alive():
            self._probe_thread.join(timeout=3)
        self._unpin_gateway_arp()
        logger.info("ArpEnforcer stopped.")

    def sync(self, targets: list[BlockedTarget]) -> None:
        """Non-blocking sync: updates desired target set and wakes the ARP worker immediately."""
        safe_targets: dict[str, BlockedTarget] = {}
        with self._lock:
            overrides = dict(self._ip_overrides)
        resolved: list[BlockedTarget] = []
        dropped_overrides: set[str] = set()
        for t in targets:
            mac = normalize_mac(t.mac)
            ip = t.ip.strip()
            override = overrides.get(mac)
            if override is not None:
                old_ip, new_ip = override
                if ip == old_ip:
                    ip = new_ip  # DB still has the pre-move IP; keep following the device
                else:
                    overrides.pop(mac, None)  # DB caught up (or moved again): trust DB
                    dropped_overrides.add(mac)
            resolved.append(replace(t, mac=mac, ip=ip))
        targets = resolved
        macs_by_ip: dict[str, set[str]] = {}
        for t in targets:
            macs_by_ip.setdefault(t.ip, set()).add(t.mac)
        for t in targets:
            norm = t
            if self._is_self_or_gateway(norm):
                logger.warning("Refusing to ARP-block protected/self/gateway target: %s", norm)
                continue
            if len(macs_by_ip.get(norm.ip, ())) > 1:
                logger.warning("Refusing to ARP-block %s: IP is claimed by multiple MACs", norm)
                continue
            safe_targets[norm.mac] = norm

        with self._lock:
            # Keep overrides the sniffer recorded while we were computing (not in our copy).
            for mac, ov in self._ip_overrides.items():
                if mac in dropped_overrides or mac in overrides:
                    continue
                overrides[mac] = ov
                t = safe_targets.get(mac)
                if t is not None and t.ip == ov[0]:
                    safe_targets[mac] = replace(t, ip=ov[1])
            old_map = dict(self._targets)
            self._targets = safe_targets
            self._ip_overrides = {
                mac: ov for mac, ov in overrides.items() if mac in safe_targets
            }

            added = [t for mac, t in safe_targets.items() if mac not in old_map]
            removed = [t for mac, t in old_map.items() if mac not in safe_targets]

            now = time.monotonic()
            for t in added:
                # Trigger an immediate liveness probe in the background worker
                self._last_probe.pop(t.mac, None)
                if t.recently_active:
                    # The router lists it as connected: cut the router side right away
                    # rather than waiting for our probe (gateway frames can't flood).
                    self._grace_until[t.mac] = now + GATEWAY_GRACE_SECONDS
                logger.info("ARP QUEUED BLOCK %s (%s / %s)", t.name, t.mac, t.ip)

            for t in removed:
                was_poisoned = t.mac in self._poisoned_macs
                self._poisoned_macs.discard(t.mac)
                self._alive_until.pop(t.mac, None)
                self._last_probe.pop(t.mac, None)
                self._last_poison_at.pop(t.mac, None)
                self._missed_probes.pop(t.mac, None)
                self._grace_until.pop(t.mac, None)
                self._burst_until.pop(t.mac, None)
                if was_poisoned:
                    self._pending_restore.append(t)

        if added or removed:
            self._wake_event.set()
            self._probe_wake.set()

    def release_all(self) -> None:
        with self._lock:
            previous = [
                t for mac, t in self._targets.items() if mac in self._poisoned_macs
            ]
            previous.extend(self._pending_restore)
            self._targets.clear()
            self._alive_until.clear()
            self._last_probe.clear()
            self._poisoned_macs.clear()
            self._pending_restore.clear()
            self._last_poison_at.clear()
            self._ip_overrides.clear()
            self._missed_probes.clear()
            self._grace_until.clear()
            self._burst_until.clear()

        seen: set[str] = set()
        for t in previous:
            if t.mac in seen:
                continue
            seen.add(t.mac)
            try:
                self._restore_target(t)
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("ARP restore failed during release_all for %s: %s", t.mac, exc)
        if seen:
            logger.info("ARP release_all restored %d active device(s).", len(seen))

    def target_status(self) -> dict[int, dict]:
        now = time.monotonic()
        out: dict[int, dict] = {}
        with self._lock:
            for mac, t in self._targets.items():
                alive = now < self._alive_until.get(mac, 0.0)
                cut = alive or now < self._grace_until.get(mac, 0.0)
                last_poison = self._last_poison_at.get(mac)
                out[t.device_id] = {
                    "state": "blocking" if cut and last_poison is not None else "waiting",
                    "router_only": cut and not alive,
                    "ip": t.ip,
                    "last_poison_age": round(now - last_poison, 1) if last_poison else None,
                }
        return out

    def status(self) -> dict:
        now = time.monotonic()
        with self._lock:
            count = len(self._targets)
            alive_count = sum(
                1 for mac in self._targets if now < self._alive_until.get(mac, 0.0)
            )
        return {
            "enforcer": self.name,
            "mode": "live",
            "active_targets": count,
            "alive_targets": alive_count,
            "interface": self._resolved_iface,
            "gateway_ip": self.gateway_ip,
            "gateway_mac": self.gateway_mac,
            "host_ip": self.host_ip,
            "host_mac": self.host_mac,
            "blackhole_mac": BLACKHOLE_MAC,
            "last_error": self._last_error,
        }
