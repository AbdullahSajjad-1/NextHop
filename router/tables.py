"""Routing table entries and the forwarding table built from them."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Mapping, Optional, Tuple

from router.algorithms import LOCAL

HOST = "HOST"  # route kind: deliver to an endpoint attached to this router


@lru_cache(maxsize=4096)
def network(prefix: str) -> ipaddress.IPv4Network:
    """Parse "10.200.1.0/24"; raises ValueError if malformed. Cached: the same few prefixes
    arrive in every routing message, and parsing them dominated the cost of a vector."""
    if not isinstance(prefix, str):
        raise ValueError(f"prefix must be a string, not {prefix!r}")
    return ipaddress.IPv4Network(prefix)


@dataclass(frozen=True)
class Route:
    next_hop: str  # neighbor router id, LOCAL or HOST
    cost: int

    def __str__(self):
        return f"{self.next_hop:<5} cost {self.cost}"


class ForwardingTable:
    """Longest-prefix match, prepared once per routing change instead of once per packet.

    Routing decides the rows; forwarding only reads them. Rows are sorted from
    the longest prefix to the shortest, so the first row that matches wins.
    """

    def __init__(self, routes: Mapping[str, Route]):
        nets = [(network(prefix), route) for prefix, route in routes.items()]
        nets.sort(key=lambda row: row[0].prefixlen, reverse=True)
        self.rows = [(int(net.netmask), int(net.network_address), net, route)
                     for net, route in nets]

    def lookup(self, dst_vip: str) -> Optional[Tuple[ipaddress.IPv4Network, Route]]:
        addr = int(ipaddress.IPv4Address(dst_vip))
        for mask, network, net, route in self.rows:
            if addr & mask == network:
                return net, route
        return None


__all__ = ["HOST", "LOCAL", "ForwardingTable", "Route", "network"]
