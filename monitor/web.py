"""Serves the dashboard and streams changes to the browser (Server-Sent Events)."""
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PAGE = Path(__file__).with_name("dashboard.html")


def web_server(monitor, addr):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.head("text/html; charset=utf-8")
                self.wfile.write(PAGE.read_bytes())
            elif self.path == "/time":  # lets the browser correct for clock differences
                self.head("application/json")
                self.wfile.write(json.dumps(time.time()).encode())
            elif self.path == "/events":
                self.head("text/event-stream")
                try:
                    self.stream()
                except OSError:
                    pass  # browser closed the page
            else:
                self.send_error(404)

        def head(self, content_type):
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def stream(self):
            seen, version, first = monitor.sequence, -1, True
            while True:
                with monitor.changed:
                    monitor.changed.wait_for(lambda: monitor.version != version, timeout=1)
                    fresh = monitor.version != version
                    fresh = monitor.version != version
                    fresh = monitor.version != version
                    version = monitor.version
                    message = monitor.view(seen)
                    if not fresh:
                        message["changed"] = None
                    if not fresh:
                        message["changed"] = None
                    if not fresh:
                        message["changed"] = None
                    seen = monitor.sequence
                if first:
                    message["topology"] = monitor.topology()
                    message["changed"] = None  # old news, not a delay sample
                    first = False
                self.wfile.write(f"data: {json.dumps(message)}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.03)  # batch bursts

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(addr, Handler)
