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
            with monitor.changed:
                seen = monitor.version
                message = {**monitor.view(seen), "topology": monitor.topology()}
            while True:
                self.wfile.write(f"data: {json.dumps(message)}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.03)  # batch bursts
                with monitor.changed:
                    # Send at least once a second, so a closed page is noticed.
                    monitor.changed.wait_for(lambda: monitor.version != seen, timeout=1)
                    message = monitor.view(seen)
                    seen = monitor.version

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(addr, Handler)
