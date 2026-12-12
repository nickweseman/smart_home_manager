from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class BlockedTarget:
    device_id: int
    mac: str
    ip: str
    name: str = ""


class BaseEnforcer(ABC):
    """Pluggable enforcement backend (ARP blackhole, BGW Packet Filter, or Noop dry-run)."""

    name: str = "base"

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
