#!/usr/bin/env python3
"""Merge classic pcap files (one per interface) into a single pcapng.

    python3 scripts/pcap_merge.py out.pcapng in1.pcap:"os-router eth0 (subnet1)" in2.pcap:"..."

tcpdump only writes classic pcap, which holds one interface per file. pcapng
keeps one Interface Description Block per input, so Wireshark shows the frame
on each side of os-router with its real Ethernet header and an interface name.
Standard library only.
"""
from __future__ import annotations

import struct
import sys

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 6), b"\xa1\xb2\xc3\xd4": (">", 6),   # microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 9), b"\xa1\xb2\x3c\x4d": (">", 9),   # nanosecond
}


def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24 or data[:4] not in PCAP_MAGICS:
        raise ValueError(f"{path}: not a classic pcap file")
    endian, tsresol = PCAP_MAGICS[data[:4]]
    snaplen, linktype = struct.unpack(endian + "II", data[16:24])
    packets, off = [], 24
    while off + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if off + incl > len(data):
            break  # truncated last record (capture killed mid-write)
        packets.append((sec * 10 ** tsresol + frac, orig, data[off:off + incl]))
        off += incl
    return {"linktype": linktype & 0xFFFF, "snaplen": snaplen, "tsresol": tsresol, "packets": packets}


def _opt(code: int, value: bytes) -> bytes:
    pad = (-len(value)) % 4
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * pad


def _block(btype: int, body: bytes) -> bytes:
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path, inputs):
    out = bytearray()
    shb_opts = _opt(4, b"p6 mini internet pcap_merge.py") + _opt(0, b"")
    out += _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + shb_opts)
    events = []
    for idx, (name, cap) in enumerate(inputs):
        opts = _opt(2, name.encode()) + _opt(9, bytes([cap["tsresol"]])) + _opt(0, b"")
        out += _block(0x00000001, struct.pack("<HHI", cap["linktype"], 0, cap["snaplen"]) + opts)
        scale = 10 ** (9 - cap["tsresol"])
        for ts, orig, pkt in cap["packets"]:
            events.append((ts * scale, idx, ts, orig, pkt))
    events.sort(key=lambda e: (e[0], e[1]))
    for _, idx, ts, orig, pkt in events:
        pad = (-len(pkt)) % 4
        body = struct.pack("<IIIII", idx, ts >> 32, ts & 0xFFFFFFFF, len(pkt), orig) + pkt + b"\x00" * pad
        out += _block(0x00000006, body)
    with open(path, "wb") as f:
        f.write(out)
    return len(events)


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    inputs = []
    for spec in argv[2:]:
        path, _, name = spec.partition(":")
        inputs.append((name or path, read_pcap(path)))
    n = write_pcapng(argv[1], inputs)
    print(f"wrote {argv[1]}: {n} packets from {len(inputs)} interface(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
