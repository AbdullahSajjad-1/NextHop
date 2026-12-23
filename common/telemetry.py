"""Router-to-monitor telemetry over TCP: 4-byte big-endian length, then JSON.

Every connection starts with a "state" message (the whole current state), then
carries events as they happen. Every ALIVE_EVERY seconds the router sends "alive"
and the monitor echoes it. TCP alone does not notice a laptop that leaves the
Wi-Fi without closing its connections; SILENCE_LIMIT seconds without a word does.
"""
import json
import select
import socket
import struct
import threading
import time
from collections import deque

MAX_MESSAGE = 64 * 1024
ALIVE_EVERY = 2.0
SILENCE_LIMIT = 6.0


def frame(obj):
    data = json.dumps(obj).encode()
    return struct.pack("!I", len(data)) + data   # 4-byte length, then JSON


def unframe(buffer):
    messages = []
    while len(buffer) >= 4:
        (size,) = struct.unpack("!I", buffer[:4])
        if size > MAX_MESSAGE:
            raise ValueError("message too large")
        if len(buffer) < 4 + size:
            break                                # wait for the rest
        messages.append(json.loads(buffer[4:4 + size]))
        buffer = buffer[4 + size:]
    return messages, buffer                      # keep the leftovers


class TelemetryClient:
    """Sends from its own thread, so a slow or dead monitor never blocks routing."""

    def __init__(self, addr, lock, state, retry=1.0):
        self.addr, self.lock, self.state, self.retry = addr, lock, state, retry
        self.queue = deque(maxlen=1000)          # full queue drops the oldest
        self.wake = threading.Event()
        self.running = True
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self):
        self.thread.start()

    def send(self, message):
        self.queue.append(message)
        self.wake.set()

    def stop(self):
        self.running = False
        self.wake.set()

    def run(self):
        while self.running:
            try:
                with socket.create_connection(self.addr, timeout=2) as sock:
                    self.stream(sock)
            except OSError:
                time.sleep(self.retry)

    def stream(self, sock):
        # Every new connection starts with the full current state.
        with self.lock:
            self.queue.clear()
            first = self.state()
        sock.sendall(frame(first))
        heard = time.monotonic()
        alive_due = heard + ALIVE_EVERY
        while self.running:
            self.wake.wait(0.2)
            self.wake.clear()
            now = time.monotonic()
            # The monitor only echoes "alive", so what it says does not matter, only that it does.
            if select.select([sock], [], [], 0)[0]:
                if not sock.recv(4096):
                    raise ConnectionError("monitor closed the connection")
                heard = now
            if now - heard > SILENCE_LIMIT:
                raise ConnectionError("monitor is silent")
            if now >= alive_due:
                sock.sendall(frame({"t": time.time(), "router": first["router"], "kind": "alive"}))
                alive_due = now + ALIVE_EVERY
            while self.queue:
                sock.sendall(frame(self.queue.popleft()))
