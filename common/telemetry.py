import json
import struct

MAX_MESSAGE = 64 * 1024

def frame(obj):
    data = json.dumps(obj).encode()
    return struct.pack("!I", len(data)) + data   

def unframe(buffer):
    messages = []
    while len(buffer) >= 4:
        (size,) = struct.unpack("!I", buffer[:4])
        if size > MAX_MESSAGE:
            raise ValueError("message too large")
        if len(buffer) < 4 + size:
            break                                
        messages.append(json.loads(buffer[4:4 + size]))
        buffer = buffer[4 + size:]
    return messages, buffer                      