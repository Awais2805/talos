"""What every traffic source implements."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from talos.web.hub import Hub


class Source(Protocol):
    mode: str  # live | replay | demo

    async def run(self, hub: Hub) -> None:
        """Feed the hub until cancelled; a replay may return. A player's source
        may be run again afterwards and starts from the beginning."""
