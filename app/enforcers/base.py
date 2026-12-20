from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class BlockedTarget:
    device_id: int
    mac: str
    ip: str
    name: str = ""
    # The router currently lists the device as connected (discovery's `active`). Lets the
    # ARP enforcer cut the router side at once, before its own liveness probe answers.
    recently_active: bool = False


class BaseEnforcer(ABC):
    """Pluggable enforcement backend (ARP blackhole, BGW Packet Filter, or Noop dry-run)."""

    name: str = "base"

    # Optional hook set by the Reconciler: on_ip_change(device_id, mac, old_ip, new_ip) is
    # called when the enforcer sees a blocked device start using a different IPv4 address.
    on_ip_change: Callable[[int, str, str, str], None] | None = None

    @abstractmethod
    def start(self) -> None:
        """Initialize background workers or network handles."""

    @abstractmethod
    def stop(self) -> None:
        """Gracefully release active blocks and stop background workers."""

    @abstractmethod
    def sync(self, targets: list[BlockedTarget]) -> None:
        """Make the active enforced block set match `targets`."""

    @abstractmethod
    def release_all(self) -> None:
        """Immediately unblock every device (panic / restore escape hatch)."""

    def status(self) -> dict:
        return {"enforcer": self.name}

    def target_status(self) -> dict[int, dict]:
        """Per-device enforcement detail keyed by device_id.

        Each value has `state` ("blocking", "waiting" or "dry_run") and `ip`.
        """
        return {}
