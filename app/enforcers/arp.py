from __future__ import annotations

import logging
import re
import subprocess
import threading
import time

from app.config import normalize_mac
from app.enforcers.base import BaseEnforcer, BlockedTarget

logger = logging.getLogger("shm.enforcer.arp")

_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")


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

    - Periodically tells each blocked target that this PC is the gateway, and tells
      the gateway that this PC is the target. With Windows IP forwarding disabled
      (Windows default), redirected packets are silently dropped.
    - Sniffs ARP who-has requests from blocked MACs (or from the gateway for blocked
      IPs) and replies immediately so waking iOS/Android devices stay paused.
    - Sends real ARP restoration bursts on unblock, release_all, and shutdown for
      ~1 second recovery.
    - Fails open if the process or PC stops.
    """

    name = "arp"

    def __init__(
        self,
        gateway_ip: str,
        interface: str = "",
        interval: float = 1.5,
    ) -> None:
        self.gateway_ip = gateway_ip
        self.interface = interface
        self.interval = max(0.5, interval)

        self._lock = threading.Lock()
        self._targets: dict[str, BlockedTarget] = {}
        self._stop_event = threading.Event()
        self._poison_thread: threading.Thread | None = None
        self._sniff_thread: threading.Thread | None = None

        self.gateway_mac: str = ""
        self.host_ip: str = ""
        self.host_mac: str = ""
        self._resolved_iface: str = ""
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

        # Resolve gateway MAC via live ARP who-has first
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
        logger.info(
            "ArpEnforcer initialized: iface=%s host=%s (%s) gateway=%s (%s)",
            self._resolved_iface,
            self.host_ip,
            self.host_mac,
            self.gateway_ip,
            self.gateway_mac,
        )

    def _is_self_or_gateway(self, target: BlockedTarget) -> bool:
        mac = normalize_mac(target.mac)
        if not target.ip or not mac:
            return True
        if target.ip in (self.gateway_ip, self.host_ip):
            return True
        if mac in (self.gateway_mac, self.host_mac):
            return True
        return False

    def _poison_target(self, target: BlockedTarget) -> None:
        if not self.gateway_mac or not self.host_mac or self._is_self_or_gateway(target):
            return
        sc = self._import_scapy()
        Ether = sc["Ether"]
        ARP = sc["ARP"]
        sendp = sc["sendp"]

        # 1. Tell target: gateway IP is at host PC's MAC
        to_target = Ether(dst=target.mac) / ARP(
            op=2,
            pdst=target.ip,
            hwdst=target.mac,
            psrc=self.gateway_ip,
            hwsrc=self.host_mac,
        )
        # 2. Tell gateway: target IP is at host PC's MAC
        to_gateway = Ether(dst=self.gateway_mac) / ARP(
            op=2,
            pdst=self.gateway_ip,
            hwdst=self.gateway_mac,
            psrc=target.ip,
            hwsrc=self.host_mac,
        )
        sendp([to_target, to_gateway], iface=self._resolved_iface, verbose=False)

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

    def _poison_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                snapshot = list(self._targets.values())
            for target in snapshot:
                if self._stop_event.is_set():
                    break
                try:
                    self._poison_target(target)
                except Exception as exc:
                    self._last_error = str(exc)
                    logger.warning("ARP poison failed for %s (%s): %s", target.name, target.ip, exc)
            self._stop_event.wait(self.interval)

    def _handle_sniffed_arp(self, pkt) -> None:
        sc = self._import_scapy()
        ARP = sc["ARP"]
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        # Only react to ARP who-has requests (op=1)
        if getattr(arp, "op", None) != 1:
            return

        src_mac = normalize_mac(getattr(arp, "hwsrc", ""))
        pdst = str(getattr(arp, "pdst", ""))

        target: BlockedTarget | None = None
        with self._lock:
            if src_mac in self._targets and pdst == self.gateway_ip:
                target = self._targets[src_mac]
            elif src_mac == self.gateway_mac:
                for candidate in self._targets.values():
                    if candidate.ip == pdst:
                        target = candidate
                        break

        if target is not None:
            try:
                self._poison_target(target)
            except Exception as exc:
                self._last_error = str(exc)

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
        self._poison_thread = threading.Thread(
            target=self._poison_loop, name="shm-arp-poison", daemon=True
        )
        self._sniff_thread = threading.Thread(
            target=self._sniff_loop, name="shm-arp-sniff", daemon=True
        )
        self._poison_thread.start()
        self._sniff_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.release_all()
        if self._poison_thread and self._poison_thread.is_alive():
            self._poison_thread.join(timeout=3)
        if self._sniff_thread and self._sniff_thread.is_alive():
            self._sniff_thread.join(timeout=3)
        logger.info("ArpEnforcer stopped.")

    def sync(self, targets: list[BlockedTarget]) -> None:
        safe_targets: dict[str, BlockedTarget] = {}
        for t in targets:
            norm = BlockedTarget(
                device_id=t.device_id,
                mac=normalize_mac(t.mac),
                ip=t.ip.strip(),
                name=t.name,
            )
            if self._is_self_or_gateway(norm):
                logger.warning("Refusing to ARP-block protected/self/gateway target: %s", norm)
                continue
            safe_targets[norm.mac] = norm

        with self._lock:
            old_map = dict(self._targets)
            self._targets = safe_targets

        added = [t for mac, t in safe_targets.items() if mac not in old_map]
        removed = [t for mac, t in old_map.items() if mac not in safe_targets]

        for t in added:
            logger.info("ARP BLOCK %s (%s / %s)", t.name, t.mac, t.ip)
            try:
                self._poison_target(t)
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("Initial ARP poison failed for %s: %s", t.mac, exc)

        for t in removed:
            logger.info("ARP UNBLOCK (restoring) %s (%s / %s)", t.name, t.mac, t.ip)
            try:
                self._restore_target(t)
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("ARP restore failed for %s: %s", t.mac, exc)

    def release_all(self) -> None:
        with self._lock:
            previous = list(self._targets.values())
            self._targets.clear()
        for t in previous:
            try:
                self._restore_target(t)
            except Exception as exc:
                self._last_error = str(exc)
                logger.warning("ARP restore failed during release_all for %s: %s", t.mac, exc)
        if previous:
            logger.info("ARP release_all restored %d device(s).", len(previous))

    def status(self) -> dict:
        with self._lock:
            count = len(self._targets)
        return {
            "enforcer": self.name,
            "mode": "live",
            "active_targets": count,
            "interface": self._resolved_iface,
            "gateway_ip": self.gateway_ip,
            "gateway_mac": self.gateway_mac,
            "host_ip": self.host_ip,
            "host_mac": self.host_mac,
            "last_error": self._last_error,
        }
