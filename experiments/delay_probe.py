#!/usr/bin/env python3
"""Read the dashboard's event stream like a browser and print how old each event is, in ms."""
import json
import sys
import time
import urllib.request

with urllib.request.urlopen(sys.argv[1]) as stream:
    for line in stream:
        if line.startswith(b"data: "):
            now = time.time()
            for t in json.loads(line[6:])["events"]:
                print(f"{(now - t) * 1000:.3f}", flush=True)
