"""Repeating timer for the router's timer thread."""
from __future__ import annotations

import time


class Periodic:
    """due() is true once per interval. After a stall it fires once, not in a catch-up burst.

    Uses the monotonic clock, so an NTP correction cannot expire a neighbor.
    """

    def __init__(self, interval: float, first_in: float = 0.0):
        self.interval = interval
        self.next = time.monotonic() + first_in

    def due(self, now: float) -> bool:
        if now < self.next:
            return False
        self.next += self.interval
        if self.next <= now:
            self.next = now + self.interval
        return True
