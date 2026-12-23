"""Load and validate config/topology.json. Every address, port, cost and key comes from here."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "topology.json"

Addr = Tuple[str, int]


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class RouterCfg:
    id: str
    machine: str
    ip: str
    port: int
    vip: str
    prefix: str

    @property
    def addr(self) -> Addr:
        return (self.ip, self.port)


@dataclass(frozen=True)
class EndpointCfg:
    name: str
    machine: str
    ip: str
    port: int
    vip: str
    router: str

    @property
    def addr(self) -> Addr:
        return (self.ip, self.port)


@dataclass(frozen=True)
class Link:
    a: str
    b: str
    cost: int


@dataclass
class Topology:
    path: Path
    raw: dict
    hmac_key: bytes
    timers: Dict[str, float]
    default_ttl: int
    max_payload: int
    dv_infinity: int
    machines: Dict[str, dict]
    routers: Dict[str, RouterCfg]
    links: List[Link]
    endpoints: Dict[str, EndpointCfg]
    _adj: Dict[str, Dict[str, int]] = field(default_factory=dict)
    monitor: Optional[Addr] = None  # TCP telemetry server
    rate_limit: float = 0  # frames per second accepted from one known sender; 0 is no limit
    stranger_limit: float = 0  # the same for all unknown senders together

    def neighbors(self, rid: str) -> Dict[str, int]:
        """{neighbor_id: link_cost} for router rid."""
        return dict(self._adj[rid])

    def link_cost(self, a: str, b: str) -> int:
        return self._adj[a][b]

    def router_by_addr(self) -> Dict[Addr, str]:
        return {r.addr: r.id for r in self.routers.values()}

    def endpoints_on(self, rid: str) -> Dict[str, EndpointCfg]:
        """Endpoints whose gateway router is rid, keyed by VIP."""
        return {e.vip: e for e in self.endpoints.values() if e.router == rid}


def load_topology(path=None) -> Topology:
    path = Path(path) if path else DEFAULT_CONFIG
    try:
        raw = json.loads(path.read_text())
    except FileNotFoundError:
        raise ConfigError(f"config not found: {path}") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: invalid JSON: {e}") from None

    def need(obj, key, where):
        if key not in obj:
            raise ConfigError(f"{path}: missing '{key}' in {where}")
        return obj[key]

    key = need(need(raw, "security", "root"), "hmac_key", "security")
    if not isinstance(key, str) or len(key) < 8:
        raise ConfigError("security.hmac_key must be a string of at least 8 characters")

    timers = {
        "hello_interval": 1.0, "dead_interval": 3.0, "lsa_refresh": 5.0,
        "lsa_max_age": 20.0, "dv_interval": 2.0, "stats_interval": 10.0,
    }
    timers.update({k: float(v) for k, v in raw.get("timers", {}).items()})
    proto = raw.get("protocol", {})

    machines = need(raw, "machines", "root")
    for name, m in machines.items():
        ipaddress.IPv4Address(need(m, "ip", f"machines.{name}"))

    routers: Dict[str, RouterCfg] = {}
    seen_addrs = {}
    for rid, r in need(raw, "routers", "root").items():
        machine = need(r, "machine", f"routers.{rid}")
        if machine not in machines:
            raise ConfigError(f"router {rid}: unknown machine '{machine}'")
        cfg = RouterCfg(
            id=rid, machine=machine, ip=machines[machine]["ip"],
            port=int(need(r, "port", f"routers.{rid}")),
            vip=str(ipaddress.IPv4Address(need(r, "vip", f"routers.{rid}"))),
            prefix=str(ipaddress.IPv4Network(need(r, "prefix", f"routers.{rid}"))),
        )
        if ipaddress.IPv4Address(cfg.vip) not in ipaddress.IPv4Network(cfg.prefix):
            raise ConfigError(f"router {rid}: vip {cfg.vip} not inside prefix {cfg.prefix}")
        if cfg.addr in seen_addrs:
            raise ConfigError(f"router {rid}: address {cfg.addr} already used by {seen_addrs[cfg.addr]}")
        seen_addrs[cfg.addr] = rid
        routers[rid] = cfg

    adj: Dict[str, Dict[str, int]] = {rid: {} for rid in routers}
    links: List[Link] = []
    for i, l in enumerate(need(raw, "links", "root")):
        a, b, cost = need(l, "a", f"links[{i}]"), need(l, "b", f"links[{i}]"), need(l, "cost", f"links[{i}]")
        if a not in routers or b not in routers:
            raise ConfigError(f"links[{i}]: unknown router in {a}-{b}")
        if a == b:
            raise ConfigError(f"links[{i}]: self-loop {a}")
        if not isinstance(cost, int) or cost <= 0:
            raise ConfigError(f"links[{i}]: cost must be a positive integer")
        if b in adj[a]:
            raise ConfigError(f"links[{i}]: duplicate link {a}-{b}")
        adj[a][b] = cost
        adj[b][a] = cost
        links.append(Link(a, b, cost))

    endpoints: Dict[str, EndpointCfg] = {}
    for name, e in raw.get("endpoints", {}).items():
        machine = need(e, "machine", f"endpoints.{name}")
        rid = need(e, "router", f"endpoints.{name}")
        if machine not in machines or rid not in routers:
            raise ConfigError(f"endpoint {name}: unknown machine or router")
        ep = EndpointCfg(
            name=name, machine=machine, ip=machines[machine]["ip"],
            port=int(need(e, "port", f"endpoints.{name}")),
            vip=str(ipaddress.IPv4Address(need(e, "vip", f"endpoints.{name}"))),
            router=rid,
        )
        if ipaddress.IPv4Address(ep.vip) not in ipaddress.IPv4Network(routers[rid].prefix):
            raise ConfigError(f"endpoint {name}: vip {ep.vip} not inside {rid}'s prefix")
        if ep.addr in seen_addrs:
            raise ConfigError(f"endpoint {name}: address {ep.addr} already used by {seen_addrs[ep.addr]}")
        seen_addrs[ep.addr] = name
        endpoints[name] = ep

    monitor = None
    if "monitor" in raw:
        m = raw["monitor"]
        monitor = (str(ipaddress.IPv4Address(need(m, "ip", "monitor"))), int(need(m, "port", "monitor")))

    return Topology(
        path=path, raw=raw, hmac_key=key.encode("utf-8"), timers=timers,
        default_ttl=int(proto.get("default_ttl", 16)),
        max_payload=int(proto.get("max_payload", 8192)),
        dv_infinity=int(proto.get("dv_infinity", 16)),
        machines=machines, routers=routers, links=links, endpoints=endpoints, _adj=adj, monitor=monitor,
        rate_limit=float(proto.get("rate_limit", 0)), stranger_limit=float(proto.get("stranger_limit", 0)),
    )
