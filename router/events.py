"""Machine-readable record of what a router did, one JSON object per line.

The text log is for people; this file is for programs. The experiment runner
reads it to rebuild every routing table and to time convergence. Kinds:

    neighbor      nbr, state (up or down), reason, event
    route_update  event, convergence_ms, changes {prefix: [next_hop, cost] or null}
    snapshot      tx, rx, triggered {type: [messages, bytes]}, forwarded, dropped, cpu_s
"""
from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path
from typing import Optional


class LineWriter:
    """Queue lines now, write them later. The timer thread calls flush(), so a slow disk
    (a Docker shared folder takes milliseconds per write) never delays routing or forwarding."""

    def __init__(self, file):
        self.file = file
        self.lines: deque = deque()  # append and popleft are thread-safe

    def add(self, line: str):
        self.lines.append(line + "\n")

    def flush(self):
        batch = [self.lines.popleft() for _ in range(len(self.lines))]
        if batch:
            self.file.write("".join(batch))
            self.file.flush()


class EventLog:
    def __init__(self, router_id: str, path: Optional[Path] = None):
        self.router_id = router_id
        self.sink = None  # telemetry callback
        self.out = LineWriter(open(path, "w")) if path else None

    def emit(self, kind: str, **fields):
        if not (self.out or self.sink):
            return
        record = {"t": time.time(), "router": self.router_id, "kind": kind, **fields}
        if self.sink and kind != "snapshot":
            self.sink(record)
        if self.out:
            self.out.add(json.dumps(record, separators=(",", ":")))

    def flush(self):
        if self.out:
            self.out.flush()
