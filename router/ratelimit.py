"""Per-sender rate limit, so a flood from one sender cannot starve the others.

A token bucket per known sender (neighbor routers, attached endpoints, the operator
tool): it holds at most one second's worth of frames and refills steadily. Everyone
else shares one small bucket, so inventing new source ports does not help an attacker.
The check comes before the checksum and the HMAC, which cost far more than it does.
"""
from __future__ import annotations

import time


class TokenBucket:
    def __init__(self, rate: float, now: float):
        self.rate, self.tokens, self.last = rate, rate, now

    def take(self, now: float) -> bool:
        self.tokens = min(self.rate, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class RateLimiter:
    """allow(sender) is False when the frame should be dropped unread. A rate of 0 means no limit."""

    def __init__(self, known, rate: float, stranger_rate: float, clock=time.monotonic):
        self.clock, self.limited = clock, bool(rate and stranger_rate)
        now = clock()
        self.buckets = {addr: TokenBucket(rate, now) for addr in known}
        self.strangers = TokenBucket(stranger_rate, now)

    def allow(self, addr) -> bool:
        return not self.limited or self.buckets.get(addr, self.strangers).take(self.clock())
