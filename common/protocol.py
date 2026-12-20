"""P6NET/1.0 wire protocol: a fixed 34-byte big-endian header plus a payload.

    offset size field
    0      2    Magic        b'P6' (0x50 0x36)
    2      1    Version      0x01
    3      1    MsgType      see MsgType
    4      1    TTL          decremented at every router hop
    5      1    Flags        0x01 requires ACK, 0x02 poisoned reverse enabled
    6      2    Checksum     16-bit one's complement Internet checksum (RFC 1071)
    8      4    SrcVIP       packed IPv4 virtual address
    12     4    DstVIP       packed IPv4 virtual address
    16     2    PayloadLen   payload length in bytes (max 8192)
    18     16   HMAC         HMAC-SHA256 truncated to 16 bytes
    34     ...  Payload      UTF-8 JSON or raw bytes

The checksum and the HMAC each cover the other's field, so one of them has to
be computed first. The order used here is:

    1. HMAC     = HMAC-SHA256(key, header[checksum=0, hmac=0] + payload)[:16]
    2. Checksum = inet_checksum(header[checksum=0, hmac=HMAC] + payload)

The receiver checks the checksum first (cheap; catches corruption), then the
HMAC (catches forgery and tampering).
"""
from __future__ import annotations

import enum
import hashlib
import hmac as _hmac
import ipaddress
import json
import struct
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Tuple, Union

MAGIC = b"P6"
VERSION = 0x01
HEADER_FMT = "!2sBBBBH4s4sH16s"
HEADER_LEN = struct.calcsize(HEADER_FMT)
HMAC_LEN = 16
MAX_PAYLOAD = 8192
DEFAULT_TTL = 16
ZERO_HMAC = b"\x00" * HMAC_LEN

assert HEADER_LEN == 34, HEADER_LEN


class MsgType(enum.IntEnum):
    HELLO = 0x01
    LSA = 0x02
    DV = 0x03
    DATA = 0x04
    ACK = 0x05
    TRACE_TTL_EXCEEDED = 0x06
    CTRL_LINK_STATE = 0x07
    DEST_UNREACHABLE = 0x08


class Unreachable(enum.IntEnum):
    """Error codes carried in a DEST_UNREACHABLE payload."""
    NO_ROUTE = 0      # no prefix in the routing table covers the destination
    NO_SUCH_HOST = 1  # the prefix is local, but no endpoint has that address

    @property
    def text(self) -> str:
        return self.name.lower().replace("_", " ")


FLAG_REQUIRES_ACK = 0x01
FLAG_POISONED_REVERSE = 0x02


class ProtocolError(ValueError):
    """A frame failed validation. `header` holds whatever header fields could be parsed."""

    reason = "invalid frame"

    def __init__(self, message: str, header: Optional[dict] = None):
        super().__init__(message)
        self.header = header or {}


class BadLength(ProtocolError):
    reason = "bad length"


class BadMagic(ProtocolError):
    reason = "bad magic"


class BadVersion(ProtocolError):
    reason = "bad version"


class BadType(ProtocolError):
    reason = "unknown message type"


class PayloadTooLarge(ProtocolError):
    reason = "payload too large"


class BadChecksum(ProtocolError):
    reason = "checksum mismatch"


class BadHMAC(ProtocolError):
    reason = "HMAC verification failed"


@dataclass
class Packet:
    msg_type: int
    src_vip: str
    dst_vip: str
    payload: bytes = b""
    ttl: int = DEFAULT_TTL
    flags: int = 0
    version: int = VERSION
    checksum: int = 0
    hmac: bytes = ZERO_HMAC

    @property
    def type_name(self) -> str:
        try:
            return MsgType(self.msg_type).name
        except ValueError:
            return f"0x{self.msg_type:02x}"

    def json(self) -> Any:
        return json.loads(self.payload.decode("utf-8"))

    def try_json(self) -> Optional[Any]:
        try:
            return self.json()
        except (UnicodeDecodeError, ValueError):
            return None


def encode_payload(payload: Union[bytes, str, Mapping, list, None]) -> bytes:
    if payload is None:
        return b""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def internet_checksum(data: bytes) -> int:
    """RFC 1071 16-bit one's complement of the one's complement sum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _vip_bytes(vip: str) -> bytes:
    return ipaddress.IPv4Address(vip).packed


def _header(msg_type: int, ttl: int, flags: int, checksum: int,
            src: bytes, dst: bytes, plen: int, mac: bytes) -> bytes:
    return struct.pack(HEADER_FMT, MAGIC, VERSION, msg_type, ttl, flags,
                       checksum, src, dst, plen, mac)


def compute_hmac(key: bytes, header_zeroed: bytes, payload: bytes) -> bytes:
    return _hmac.new(key, header_zeroed + payload, hashlib.sha256).digest()[:HMAC_LEN]


def pack_packet(msg_type: int, src_vip: str, dst_vip: str,
                payload: Union[bytes, str, Mapping, list, None], key: bytes,
                ttl: int = DEFAULT_TTL, flags: int = 0,
                max_payload: int = MAX_PAYLOAD) -> bytes:
    """Build a complete P6NET frame (header + payload) ready for sendto()."""
    body = encode_payload(payload)
    if len(body) > max_payload:
        raise PayloadTooLarge(f"payload {len(body)} B exceeds {max_payload} B")
    if not 0 <= ttl <= 255:
        raise ValueError(f"ttl out of range: {ttl}")
    src, dst = _vip_bytes(src_vip), _vip_bytes(dst_vip)
    zeroed = _header(int(msg_type), ttl, flags, 0, src, dst, len(body), ZERO_HMAC)
    mac = compute_hmac(key, zeroed, body)
    with_mac = _header(int(msg_type), ttl, flags, 0, src, dst, len(body), mac)
    checksum = internet_checksum(with_mac + body)
    return _header(int(msg_type), ttl, flags, checksum, src, dst, len(body), mac) + body


def repack(pkt: Packet, key: bytes, *, ttl: Optional[int] = None,
           payload: Union[bytes, str, Mapping, list, None] = None) -> bytes:
    """Re-serialise a packet after a router changes TTL and/or payload."""
    return pack_packet(pkt.msg_type, pkt.src_vip, pkt.dst_vip,
                       pkt.payload if payload is None else payload, key,
                       ttl=pkt.ttl if ttl is None else ttl, flags=pkt.flags)


def unpack_packet(frame: bytes, key: bytes, max_payload: int = MAX_PAYLOAD) -> Packet:
    """Parse and verify a frame: length, magic, version, type, checksum, HMAC.

    Raises a ProtocolError subclass when any check fails.
    """
    if len(frame) < HEADER_LEN:
        raise BadLength(f"frame is {len(frame)} B, header needs {HEADER_LEN} B")
    (magic, version, msg_type, ttl, flags, checksum,
     src, dst, plen, mac) = struct.unpack(HEADER_FMT, frame[:HEADER_LEN])
    info = {
        "msg_type": msg_type, "ttl": ttl, "flags": flags,
        "src_vip": str(ipaddress.IPv4Address(src)),
        "dst_vip": str(ipaddress.IPv4Address(dst)), "payload_len": plen,
    }
    if magic != MAGIC:
        raise BadMagic(f"magic {magic!r} != {MAGIC!r}", info)
    if version != VERSION:
        raise BadVersion(f"version {version} != {VERSION}", info)
    if plen > max_payload:
        raise PayloadTooLarge(f"payload_len {plen} exceeds {max_payload}", info)
    if len(frame) != HEADER_LEN + plen:
        raise BadLength(f"frame is {len(frame)} B, header says {HEADER_LEN + plen} B", info)
    body = frame[HEADER_LEN:]

    with_mac = _header(msg_type, ttl, flags, 0, src, dst, plen, mac)
    expected_sum = internet_checksum(with_mac + body)
    if expected_sum != checksum:
        raise BadChecksum(f"checksum 0x{checksum:04x} != 0x{expected_sum:04x}", info)

    zeroed = _header(msg_type, ttl, flags, 0, src, dst, plen, ZERO_HMAC)
    if not _hmac.compare_digest(mac, compute_hmac(key, zeroed, body)):
        raise BadHMAC("HMAC verification failed", info)

    try:
        MsgType(msg_type)
    except ValueError:
        raise BadType(f"unknown message type 0x{msg_type:02x}", info) from None

    return Packet(msg_type=msg_type, src_vip=info["src_vip"], dst_vip=info["dst_vip"],
                  payload=body, ttl=ttl, flags=flags, version=version,
                  checksum=checksum, hmac=mac)


RoutingTable = Union[Mapping[Any, Any], Iterable[Tuple[Any, Any]]]


def longest_prefix_match(dst_vip: str, routing_table: RoutingTable
                         ) -> Optional[Tuple[ipaddress.IPv4Network, Any]]:
    """Return (network, route) for the most specific prefix containing dst_vip.

    routing_table is either a mapping {prefix: route} or an iterable of
    (prefix, route) pairs; a prefix may be a string such as "10.200.8.0/24"
    or an ipaddress.IPv4Network. Returns None when nothing matches.
    """
    addr = ipaddress.IPv4Address(dst_vip)
    items = routing_table.items() if isinstance(routing_table, Mapping) else routing_table
    best: Optional[Tuple[ipaddress.IPv4Network, Any]] = None
    for prefix, route in items:
        net = prefix if isinstance(prefix, ipaddress.IPv4Network) \
            else ipaddress.IPv4Network(prefix, strict=False)
        if addr in net and (best is None or net.prefixlen > best[0].prefixlen):
            best = (net, route)
    return best


def describe(pkt: Packet) -> str:
    return (f"{pkt.type_name} {pkt.src_vip}->{pkt.dst_vip} ttl={pkt.ttl} "
            f"flags=0x{pkt.flags:02x} len={len(pkt.payload)}")
